# Kratos Coverage Matrix

Generated from **70 playbooks**. Regenerate with `scripts/coverage-report.ps1`.

| Domain | Playbooks | ATT&CK techniques | WSTG tests |
|---|---|---|---|
| _meta | 3 | 0 | 0 |
| ad | 8 | 14 | 0 |
| c2-evasion | 6 | 9 | 0 |
| cloud | 4 | 4 | 0 |
| creds | 1 | 1 | 0 |
| network | 5 | 9 | 0 |
| phishing | 3 | 4 | 0 |
| post-exploit | 2 | 4 | 0 |
| recon | 5 | 4 | 0 |
| report | 1 | 0 | 0 |
| web | 32 | 7 | 24 |
| **total** | **70** | **49** | **24** |

## ATT&CK technique index

- `T1021` — network/net-protocol-attacks
- `T1021.002` — ad/ad-netexec
- `T1021.004` — network/ssh-operations
- `T1027` — c2-evasion/evasion-windows
- `T1048` — network/net-file-transfer-exfil
- `T1059` — network/net-reverse-shells, web/vuln-lfi, web/vuln-log-injection, web/vuln-rce, web/vuln-shell-cves, web/vuln-ssti
- `T1059.007` — web/vuln-client-side
- `T1068` — post-exploit/privesc-windows
- `T1069.002` — ad/ad-bloodhound
- `T1070` — c2-evasion/evasion-linux, c2-evasion/siem-evasion
- `T1071` — c2-evasion/c2-frameworks, network/net-reverse-shells
- `T1078` — c2-evasion/adversary-emulation, web/vuln-jwt-oauth
- `T1078.004` — cloud/cloud-aws, cloud/cloud-entra
- `T1087` — network/net-protocol-attacks
- `T1087.002` — ad/ad-bloodhound, ad/ad-recon-enum
- `T1090` — c2-evasion/opsec-egress, network/net-pivoting-tunnels
- `T1098` — ad/ad-privesc-lateral
- `T1105` — c2-evasion/c2-frameworks, network/net-file-transfer-exfil
- `T1110` — ad/ad-netexec, creds/cred-bruteforce
- `T1187` — ad/ad-coerced-auth-relay
- `T1190` — web/vuln-api-inventory, web/vuln-api-spec, web/vuln-bfla, web/vuln-cache-poisoning, web/vuln-deserialization, web/vuln-file-upload, web/vuln-graphql, web/vuln-host-header, web/vuln-jwt-oauth, web/vuln-lfi, web/vuln-llm-app, web/vuln-log-injection, web/vuln-mass-assignment, web/vuln-nosql, web/vuln-race-conditions, web/vuln-rce, web/vuln-request-smuggling, web/vuln-shell-cves, web/vuln-sqli, web/vuln-ssrf, web/vuln-ssti, web/vuln-websocket, web/vuln-xss, web/vuln-xxe, web/waf-bypass
- `T1195` — cloud/cloud-cicd
- `T1210` — ad/ad-quick-wins
- `T1484` — ad/ad-privesc-lateral
- `T1526` — cloud/cloud-aws
- `T1548.001` — post-exploit/privesc-linux
- `T1548.002` — post-exploit/privesc-windows
- `T1548.003` — post-exploit/privesc-linux
- `T1550` — web/vuln-jwt-oauth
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
- `T1595` — recon/recon-aggressive, recon/recon-network, recon/recon-web, web/vuln-api-inventory, web/vuln-api-spec, web/vuln-host-header, web/web-aggressive-discovery
- `T1595.002` — recon/recon-aggressive
- `T1610` — cloud/cloud-kubernetes
- `T1615` — ad/ad-recon-enum
- `T1649` — ad/ad-certificate-services

## OWASP WSTG index

- `WSTG-ATHN-01` — web/vuln-auth-session
- `WSTG-ATHN-04` — web/vuln-auth-session, web/vuln-jwt-oauth
- `WSTG-ATHZ-01` — web/vuln-lfi
- `WSTG-ATHZ-02` — web/vuln-bfla, web/vuln-mass-assignment
- `WSTG-ATHZ-04` — web/vuln-idor
- `WSTG-BUSL-01` — web/vuln-business-logic
- `WSTG-CLNT-01` — web/vuln-client-side
- `WSTG-CLNT-07` — web/vuln-cors-csrf
- `WSTG-CLNT-10` — web/vuln-websocket
- `WSTG-CLNT-11` — web/vuln-client-side
- `WSTG-CLNT-12` — web/vuln-client-side
- `WSTG-INPV-01` — web/vuln-xss
- `WSTG-INPV-02` — web/vuln-log-injection, web/vuln-xss
- `WSTG-INPV-05` — web/vuln-nosql, web/vuln-sqli
- `WSTG-INPV-07` — web/vuln-xxe
- `WSTG-INPV-11` — web/vuln-rce
- `WSTG-INPV-12` — web/vuln-rce
- `WSTG-INPV-15` — web/vuln-host-header, web/vuln-request-smuggling
- `WSTG-INPV-18` — web/vuln-ssti
- `WSTG-INPV-19` — web/vuln-ssrf
- `WSTG-SESS-01` — web/vuln-auth-session
- `WSTG-SESS-02` — web/vuln-auth-session, web/vuln-jwt-oauth
- `WSTG-SESS-03` — web/vuln-auth-session
- `WSTG-SESS-05` — web/vuln-cors-csrf

## Risk distribution

- high: 50
- low: 9
- medium: 11

_ATT&CK and WSTG identifiers are used as taxonomy labels; no third-party text is reproduced._
