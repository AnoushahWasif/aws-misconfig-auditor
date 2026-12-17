# aws-misconfig-auditor

Work in progress.

Finds risky settings in an AWS account from an offline export: admin policies, users without MFA, old access keys, public S3 buckets, SSH open to the internet, CloudTrail switched off. Fixed rules decide what is a finding. A local LLM then explains each finding in plain words and suggests a fix, and it can't change what was found.

The design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and the threat model in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## License

MIT
