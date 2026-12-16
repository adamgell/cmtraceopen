use app_lib::graph_api::client_credentials::parse_client_credentials_response;

#[test]
fn accepts_an_opaque_graph_token_and_uses_the_response_lifetime() {
    let response = br#"{
        "token_type": "Bearer",
        "expires_in": 3600,
        "access_token": "synthetic-opaque-graph-token"
    }"#;

    let token = parse_client_credentials_response(response, 1_000)
        .unwrap_or_else(|_| panic!("the documented bearer response should be accepted"));

    assert!(token.access_token() == "synthetic-opaque-graph-token");
    assert_eq!(token.expires_at(), 4_600);
}

#[test]
fn rejects_unusable_oauth_responses_without_echoing_credentials() {
    for response in [
        br#"{"token_type":"Basic","expires_in":60,"access_token":"synthetic-token"}"#.as_slice(),
        br#"{"token_type":"Bearer","expires_in":0,"access_token":"synthetic-token"}"#,
        br#"{"token_type":"Bearer","expires_in":60,"access_token":"synthetic-token\r\n"}"#,
        br#"{"error":"invalid_client","error_description":"synthetic-secret"}"#,
    ] {
        let Err(error) = parse_client_credentials_response(response, 1_000) else {
            panic!("an unusable OAuth response was accepted");
        };
        assert!(!error.to_string().contains("synthetic-"));
    }
}
