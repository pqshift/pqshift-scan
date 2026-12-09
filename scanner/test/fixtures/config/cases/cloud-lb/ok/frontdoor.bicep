resource domain 'Microsoft.Cdn/profiles/customDomains@2026-07-01' = {
  parent: profile
  name: 'api'
  properties: {
    hostName: 'api.example.com'
    tlsSettings: {
      certificateType: 'ManagedCertificate'
      serverTlsGroupPolicy: 'Custom'
      serverTlsGroups: [
        'X25519MLKEM768'
        'X25519'
      ]
    }
  }
}
