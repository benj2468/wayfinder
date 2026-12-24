//! [`macro@known_bug`]: a test that fails today because of a bug tracked as a
//! bean, and that reports when the bug is gone.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod expand;

use proc_macro::TokenStream;

/// Mark a test that fails because of the bug tracked as the named bean.
#[proc_macro_attribute]
pub fn known_bug(args: TokenStream, item: TokenStream) -> TokenStream {
    expand::expand(args.into(), item.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}
