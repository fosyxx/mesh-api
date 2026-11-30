# Security policy / Политика безопасности

## Supported versions

Security fixes target the current `main` branch. Historical branches and commits are not maintained releases.

## Reporting vulnerabilities

Please do not disclose security defects, provider credentials or student data in public issues, discussions or pull requests. Use GitHub's private vulnerability reporting feature under the repository's Security tab if it is enabled. Otherwise contact the repository maintainer privately and request a secure reporting channel before sending details.

Provide a description, affected version, minimal reproduction using synthetic data, impact and suggested mitigation. Never include a real Mos ID QR login link, access/refresh token, encryption key, proxy password, student name, grades or attachments. Do not test against accounts, systems or services you are not authorized to use.

## Safe deployment

- Use authorized accounts only; obtain any necessary permissions for processing school data.
- Keep HTTP disabled for local file-only integrations, or bound to loopback. The built-in cache HTTP API is **not authenticated**. A public deployment requires authentication, authorization, HTTPS and isolation of data per user at the integration layer.
- Keep .env, session files, encryption keys, logs and cache outside the source tree where possible; restrict filesystem permissions. Use an unprivileged service account.
- Do not share sessions between processes. Use the supported session locking and encrypted storage mechanisms, and retain required encryption keys securely.
- If a secret is disclosed, revoke/rotate it immediately; deleting a file or Git commit does not invalidate a credential.
- Only share redacted diagnostic outputs. The software is unofficial; security reports about external services belong to their respective operators.

## Ответственное раскрытие

Сообщайте об уязвимостях приватно. Не публикуйте в issues реальные данные учащихся, пароли, QR-ссылки, токены или материалы из МЭШ. При отсутствии приватной формы GitHub запросите у сопровождающего безопасный канал связи. Для воспроизведения используйте тестовые данные.
