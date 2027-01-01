# Security and privacy

Run Guardian locally against sites you own or have permission to audit. It never follows redirects, fetches cross-origin references, or uploads reports. DNS address checks and origin validation reduce accidental private-network requests but are not a complete DNS-rebinding defense and do not make Guardian a safe public web service. Do not expose it to untrusted users or accept untrusted target URLs via an API.

Report and state files may reveal metadata, URLs, query strings, and architecture. Keep them private and outside version control. Never submit production credentials, databases, source documents, private configuration, or real crawl outputs in issues or pull requests. Share minimal synthetic examples instead. Do not use the tool to bypass robots policy or website access controls.
