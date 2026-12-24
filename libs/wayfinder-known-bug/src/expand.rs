//! The expansion behind [`known_bug`](macro@crate::known_bug), over
//! `proc_macro2` tokens so unit tests can call it.

use proc_macro2::TokenStream;
use quote::quote;
use syn::Attribute;
use syn::Error;
use syn::ItemFn;
use syn::LitStr;
use syn::ReturnType;
use syn::Token;
use syn::Visibility;
use syn::parse::Parse;
use syn::parse::ParseStream;
use syn::parse_quote;

/// The attribute's arguments: `"wf-105"` or `"wf-105", expected = "text"`.
struct Args {
    bean: LitStr,
    expected: Option<LitStr>,
}

impl Parse for Args {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let bean = input
            .parse::<LitStr>()
            .ok()
            .filter(|id| !id.value().is_empty())
            .ok_or_else(|| input.error("name the bug's bean, as in `#[known_bug(\"wf-105\")]`"))?;
        let mut expected = None;
        if input.parse::<Option<Token![,]>>()?.is_some() && !input.is_empty() {
            let name: syn::Ident = input.parse()?;
            if name != "expected" {
                return Err(Error::new(
                    name.span(),
                    "the only option is `expected = \"...\"`",
                ));
            }
            input.parse::<Token![=]>()?;
            expected = Some(input.parse()?);
            input.parse::<Option<Token![,]>>()?;
        }
        if !input.is_empty() {
            return Err(input.error("the only option is `expected = \"...\"`"));
        }
        Ok(Self { bean, expected })
    }
}

/// Whether the last segment of an attribute's path is `name`.
fn is_named(attr: &Attribute, name: &str) -> bool {
    attr.path().segments.last().is_some_and(|s| s.ident == name)
}

/// Expand `#[known_bug(args)]` on `item`.
///
/// The test is moved into a function nested in a `#[should_panic]` one, because
/// `should_panic` refuses a test that returns a `Result`: the outer function
/// returns nothing and panics on an `Err`.
pub fn expand(args: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    let Args { bean, expected } = syn::parse2(args)?;
    let mut test: ItemFn = syn::parse2(item)?;
    let name = test.sig.ident.clone();

    // `#[test]` reads `should_panic` when it expands. Expanded first, it would
    // not see the one added here, and it leaves no `test` attribute behind.
    if !test.attrs.iter().any(|a| is_named(a, "test")) {
        return Err(Error::new_spanned(
            &name,
            "`#[known_bug]` goes on a test, above its `#[test]` attribute",
        ));
    }
    if let Some(attr) = test.attrs.iter().find(|a| is_named(a, "should_panic")) {
        return Err(Error::new_spanned(
            attr,
            "`#[known_bug]` adds `#[should_panic]` itself; a test that should panic cannot take it",
        ));
    }
    if !test.sig.inputs.is_empty() {
        return Err(Error::new_spanned(
            &test.sig.inputs,
            "`#[known_bug]` does not support a test with parameters",
        ));
    }

    let attrs = std::mem::take(&mut test.attrs);
    let vis = std::mem::replace(&mut test.vis, Visibility::Inherited);
    let asyncness = test.sig.asyncness;
    let should_panic: Attribute = match expected {
        Some(text) => parse_quote!(#[should_panic(expected = #text)]),
        None => parse_quote!(#[should_panic]),
    };
    let call = match asyncness {
        Some(_) => quote!(#name().await),
        None => quote!(#name()),
    };
    let run = match test.sig.output {
        ReturnType::Default => quote!(#call;),
        ReturnType::Type(..) => quote! {
            if let ::core::result::Result::Err(error) = #call {
                ::core::panic!("{error:?}");
            }
        },
    };
    let bean = bean.value();
    let fixed = format!(
        "`{name}` passes, so {bean} looks fixed: delete its `#[known_bug]` and complete the bean"
    );

    // Printed, not logged: it explains the harness's own "test did not panic as
    // expected", in the output shown for that failure. `extern crate` because
    // the crate under test may be `no_std`.
    Ok(quote! {
        #(#attrs)*
        #should_panic
        #vis #asyncness fn #name() {
            #test
            #run
            extern crate std;
            std::eprintln!("{}", #fixed);
        }
    })
}

#[cfg(test)]
mod tests {
    use quote::quote;

    use super::*;

    /// The expansion as text with the whitespace removed.
    fn expanded(args: TokenStream, item: TokenStream) -> String {
        expand(args, item).unwrap().to_string().replace(' ', "")
    }

    /// The message of the compile error the expansion reports.
    fn error(args: TokenStream, item: TokenStream) -> String {
        expand(args, item).unwrap_err().to_string()
    }

    fn test_fn() -> TokenStream {
        quote! { #[test] fn t() { assert!(false); } }
    }

    #[test]
    fn a_marked_test_is_expected_to_panic() {
        let out = expanded(quote!("wf-1"), test_fn());
        assert!(out.contains("#[test]"), "{out}");
        assert!(out.contains("#[should_panic]"), "{out}");
    }

    #[test]
    fn an_expected_message_is_passed_on() {
        let out = expanded(quote!("wf-1", expected = "lost"), test_fn());
        assert!(out.contains("#[should_panic(expected=\"lost\")]"), "{out}");
    }

    #[test]
    fn a_marker_must_name_a_bean() {
        for args in [quote!(), quote!(""), quote!(BEAN)] {
            assert!(error(args, test_fn()).contains("bean"));
        }
    }

    #[test]
    fn an_unknown_argument_is_an_error() {
        assert!(error(quote!("wf-1", because = "x"), test_fn()).contains("expected"));
    }

    /// `#[test]` reads `should_panic` when it expands, so below it the marker
    /// would add one too late.
    #[test]
    fn the_marker_must_be_above_the_test_attribute() {
        let message = error(quote!("wf-1"), quote! { fn t() {} });
        assert!(message.contains("above"), "{message}");
    }

    #[test]
    fn a_test_already_expected_to_panic_is_an_error() {
        let item = quote! { #[test] #[should_panic] fn t() {} };
        assert!(error(quote!("wf-1"), item).contains("should_panic"));
    }

    #[test]
    fn a_test_with_parameters_is_an_error() {
        let item = quote! { #[test] fn t(x: u8) {} };
        assert!(error(quote!("wf-1"), item).contains("parameters"));
    }
}
