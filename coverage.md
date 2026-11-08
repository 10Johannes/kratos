# Kratos Coverage Matrix

Generated from **56 playbooks**. Regenerate with `scripts/coverage-report.ps1`.

| Domain | Playbooks | ATT&CK techniques | WSTG tests |
|---|---|---|---|
| _meta | 2 | 0 | 0 |
| ad | 8 | 14 | 0 |
| c2-evasion | 6 | 9 | 0 |
| cloud | 4 | 4 | 0 |
| creds | 1 | 1 | 0 |
| network | 5 | 9 | 0 |
| phishing | 3 | 4 | 0 |
| post-exploit | 2 | 4 | 0 |
| recon | 5 | 4 | 0 |
| report | 1 | 0 | 0 |
| web | 19 | 4 | 9 |
| **total** | **56** | **47** | **9** |

## ATT&CK technique index

- `T1021` — network/net-protocol-attacks
- `T1021.002` — ad/ad-netexec
- `T1021.004` — network/ssh-operations
- `T1027` — c2-evasion/evasion-windows
- `T1048` — network/net-file-transfer-exfil
- `T1059` — network/net-reverse-shells, web/vuln-rce, web/vuln-ssti
- `T1068` — post-exploit/privesc-windows
- `T1069.002` — ad/ad-bloodhound
- `T1070` — c2-evasion/evasion-linux, c2-evasion/siem-evasion
- `T1071` — c2-evasion/c2-frameworks, network/net-reverse-shells
- `T1078` — c2-evasion/adversary-emulation
- `T1078.004` — cloud/cloud-aws, cloud/cloud-entra
- `T1087` — network/net-protocol-attacks
- `T1087.002` — ad/ad-bloodhound, ad/ad-recon-enum
- `T1090` — c2-evasion/opsec-egress, network/net-pivoting-tunnels
- `T1098` — ad/ad-privesc-lateral
- `T1105` — c2-evasion/c2-frameworks, network/net-file-transfer-exfil
- `T1110` — ad/ad-netexec, creds/cred-bruteforce
- `T1187` — ad/ad-coerced-auth-relay
- `T1190` — web/vuln-cache-poisoning, web/vuln-deserialization, web/vuln-file-upload, web/vuln-graphql-websocket, web/vuln-race-conditions, web/vuln-rce, web/vuln-request-smuggling, web/vuln-sqli, web/vuln-ssrf, web/vuln-ssti, web/vuln-xss, web/vuln-xxe, web/waf-bypass
- `T1195` — cloud/cloud-cicd
- `T1210` — ad/ad-quick-wins
- `T1484` — ad/ad-privesc-lateral
- `T1526` — cloud/cloud-aws
- `T1548.001` — post-exploit/privesc-linux
- `T1548.002` — post-exploit/privesc-windows
- `T1548.003` — post-exploit/privesc-linux
- `T1550.002` — ad/ad-privesc-lateral
- `T1552` — recon/recon-secrets-osint
- `T1557.001` — ad/ad-coerced-auth-relay
- `T1558.003` — ad/ad-kerberos
- `T1558.004` — ad/ad-kerberos
- `T1562` — c2-evasion/evasion-linux
- `T1562.001` — c2-evasion/evasion-windows
- `T1562.006` — c2-evasion/siem-evasion
- `T1566` — phishing/phishing-detection-aid
- `T1566.002` — phishing/phishing-campaign
- `T1572` — network/net-pivoting-tunnels
- `T1583.001` — phishing/phishing-infrastructure
- `T1584.001` — web/vuln-subdomain-takeover
- `T1585.001` — phishing/phishing-infrastructure
- `T1592` — recon/recon-domain, recon/recon-secrets-osint, recon/recon-web
- `T1595` — recon/recon-aggressive, recon/recon-network, recon/recon-web, web/web-aggressive-discovery
- `T1595.002` — recon/recon-aggressive
- `T1610` — cloud/cloud-kubernetes
- `T1615` — ad/ad-recon-enum
- `T1649` — ad/ad-certificate-services

## OWASP WSTG index

- `WSTG-ATHZ-04` — web/vuln-idor
- `WSTG-BUSL-01` — web/vuln-business-logic
- `WSTG-CLNT-07` — web/vuln-cors-csrf
- `WSTG-INPV-01` — web/vuln-xss
- `WSTG-INPV-02` — web/vuln-xss
- `WSTG-INPV-03` — web/vuln-sqli
- `WSTG-INPV-06` — web/vuln-rce, web/vuln-ssti
- `WSTG-INPV-07` — web/vuln-rce
- `WSTG-SESS-01` — web/vuln-auth-session

## Risk distribution

- high: 41
- low: 8
- medium: 7

_ATT&CK and WSTG identifiers are used as taxonomy labels; no third-party text is reproduced._
