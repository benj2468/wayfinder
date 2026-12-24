//! The expansion behind [`known_bug`](macro@crate::known_bug), over
//! `proc_macro2` tokens so unit tests can call it.

use proc_macro2::TokenStream;

/// Expand `#[known_bug(args)]` on `item`.
pub fn expand(_args: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    Ok(item)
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
