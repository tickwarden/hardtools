{
  "mcpServers": {
    "hardtools": {
      "type": "http",
      "url": "{{PUBLIC_MCP_URL}}",
      "extensions": {
        "com.openai": {
          "auth": {
            "type": "oauth",
            "authorizationUrl": "{{AUTHORIZATION_URL}}",
            "tokenUrl": "{{TOKEN_URL}}",
            "client": { "mode": "{{CLIENT_MODE}}" }
          }
        }
      }
    }
  }
}
