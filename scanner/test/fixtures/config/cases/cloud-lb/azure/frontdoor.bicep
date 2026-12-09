resource domain 'Microsoft.Cdn/profiles/customDomains@2026-07-01' = {
  parent: profile
  name: 'www'
  properties: {
    hostName: 'www.example.com'
    tlsSettings: {
      certificateType: 'ManagedCertificate'
      serverTlsGroupPolicy: 'Custom'
      // pqshift:expect-next config.azure.frontdoor-groups-classical
      serverTlsGroups: [
        'X25519'
        'prime256v1'
      ]
    }
  }
}
