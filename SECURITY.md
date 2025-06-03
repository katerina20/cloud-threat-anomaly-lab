# Security Policy

## Supported versions

CTAL is an initial research and demonstration release (0.1.0). Security fixes, when made,
target the latest release. CTAL is not production-ready and has not been validated on real
enterprise environments.

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the repository owner rather than
opening a public issue. Include reproduction steps, affected version, and potential impact.

## Data policy

CTAL's bundled datasets are synthetic. Do not submit production logs, personal data,
credentials, tokens, secrets, or employer/client information in issues or pull requests.

## Model artifacts (trusted deserialization)

Trained Isolation Forest models are stored as pickle-compatible joblib artifacts. Loading a
pickle executes code chosen by whoever produced the file, so **load only model artifacts
from trusted sources**. CTAL:

- never commits or packages binary model files;
- never deserializes a model uploaded through the browser — the dashboard's Isolation Forest
  mode requires a trusted server-local artifact supplied by the operator;
- verifies a loaded bundle's type and version numbers, which catches accidents but does not
  make an untrusted artifact safe.

## Privacy model

Detection, evaluation, and the dashboard make no external network or AI-service calls.
Dashboard uploads are validated through the event schema and held in memory only; nothing is
persisted to disk or transmitted.
