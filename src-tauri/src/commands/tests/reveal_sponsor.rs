#[test]
fn sponsor_destination_is_fixed_and_main_only() {
    assert_eq!(
        super::sponsor_destination("main").unwrap(),
        "https://github.com/sponsors/adamgell"
    );
    for label in ["", "Main", "main-preview", "settings"] {
        assert!(
            super::sponsor_destination(label).is_err(),
            "accepted {label:?}"
        );
    }
}
