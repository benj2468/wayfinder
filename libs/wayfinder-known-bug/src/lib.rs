//! [`macro@known_bug`]: a test that fails today because of a bug tracked as a
//! bean, and that reports when the bug is gone.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod expand;

use proc_macro::TokenStream;

/// Mark a test that fails because of the bug tracked as the named bean.
///
/// The test runs, and passes only while it fails: by a panic, or by returning
/// an `Err`. Once the bug is fixed the test fails, and says to remove the
/// marker. `scripts/bean-tests.py` fails CI while a completed or scrapped bean
/// is still named by one.
///
/// ```ignore
/// #[known_bug("wf-105", expected = "the route was dropped")]
/// #[test]
/// fn a_lost_ogm_keeps_the_route() { /* what should happen */ }
/// ```
///
/// It goes above `#[test]` or `#[tokio::test]`. `expected` is optional: text
/// the panic message or the `Err`'s `Debug` output must contain, so that the
/// test failing for some other reason is not taken for the bug. The test must
/// fail every time; one that fails only sometimes fails the run when it passes.
#[proc_macro_attribute]
pub fn known_bug(args: TokenStream, item: TokenStream) -> TokenStream {
    expand::expand(args.into(), item.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}
