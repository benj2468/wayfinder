//! Build script: compiles the management-API protobuf definitions with `prost`,
//! deriving feature-gated `serde::Serialize`/`serde::Deserialize` on every
//! generated type.
#[allow(clippy::expect_used)]
fn main() {
    let mut config = prost_build::Config::new();

    // Force the generator to use BTreeMap instead of HashMap
    config.btree_map(["."]);

    // Feature-gated serde derives on every generated type, so a host build with
    // the `serde` feature can move responses across a JSON boundary while the
    // default (no_std) build derives nothing extra.
    //
    // Both directions, not just `Serialize`: `wayfinderctl --output json` only
    // ever encodes, but `wayfinder-web` sends a snapshot of these types from its
    // server to the browser and decodes it there.
    config.type_attribute(
        ".",
        "#[cfg_attr(feature = \"serde\", derive(serde::Serialize, serde::Deserialize))]",
    );

    // The renewal provider rides in a box, so `SetAuthRequest` — and through it
    // the `WayfinderRequest` enum every dispatcher returns by value — does not
    // grow by the size of a `String`, a `Vec` and a `String` for a field only
    // an enrollment sets. Without it the request enum crosses clippy's
    // `result_large_err` threshold and every `Result<_, WayfinderRequest>` in
    // `service.rs` becomes a lint error.
    config.boxed(".wayfinder.v1alpha.SetAuthRequest.provider");
    // The same, for the firmware manifest: two byte strings and a build id
    // that only `BeginFirmwareUpdate` carries.
    config.boxed(".wayfinder.v1alpha.BeginFirmwareUpdateRequest.manifest");
    // The same, for a certificate request: four byte strings and a token, which
    // its key binding (design 75) pushed past the threshold by itself.
    config.boxed(".wayfinder.v1alpha.WayfinderRequest.request.submit_csr");

    // A request file written before design 75 has no key binding. It parses
    // as an empty one, so the CA's check is what refuses it, with a message
    // that says why, rather than the CLI calling the file "not valid JSON".
    config.field_attribute(
        ".wayfinder.v1alpha.SubmitCsrRequest.key_binding_sig",
        "#[cfg_attr(feature = \"serde\", serde(default))]",
    );

    config
        .include_file("_includes.rs")
        .compile_protos(&["protos/wayfinder/v1alpha/wayfinder.proto"], &["protos/"])
        .expect("failed to compile protos");
}
