# Rovs Productions pay API

Order + payment-tracking backend for https://rovsengine-ai.github.io/pay/ (checkout) and `/pay/admin.html` (admin).
Customers pay in their own UPI app; this service never sees card data or UPI PINs.

Env: `DATABASE_URL` (Postgres; without it a local JSON file is used, which is NOT durable on Render free),
`ADMIN_PHONE`, `ADMIN_PASS_HASH` (`node hash.js <password>`), `SESSION_SECRET`, `ALLOWED_ORIGINS`, `VPA`, `PRICE`.
