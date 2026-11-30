//! The configuration shown in the operator guides (`guides/oidc/`) is accepted by the server.

use ferroacs_server::Config;

#[test]
fn the_configuration_in_the_guides_is_accepted() {
    let guides = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guides/oidc");
    let mut providers = Vec::new();
    for guide in std::fs::read_dir(guides).unwrap() {
        let path = guide.unwrap().path();
        if path.extension().is_none_or(|e| e != "md") {
            continue;
        }
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        let text = std::fs::read_to_string(&path).unwrap();
        for block in text.split("```toml\n").skip(1) {
            let block = block.split_once("```").unwrap().0;
            // A block may add to a provider shown in another one, as the overview's does.
            let block = if block.contains("display_name") {
                block.to_owned()
            } else {
                format!(
                    "[oidc.providers.staff]\ndisplay_name = \"S\"\nissuer = \"https://s.example\"\n\
                     [oidc.providers.staff.ui]\nclient_id = \"ui\"\n{block}"
                )
            };
            let config: Config =
                toml::from_str(&block).unwrap_or_else(|e| panic!("{name}: {e}\n{block}"));
            let oidc = config.oidc.expect("an [oidc] table");
            oidc.validate().unwrap_or_else(|e| panic!("{name}: {e:#}"));
            providers.push(name.clone());
        }
    }
    providers.sort();
    assert_eq!(
        providers,
        [
            "README.md",
            "auth0.md",
            "entra.md",
            "google.md",
            "keycloak.md",
            "okta.md"
        ]
    );
}
