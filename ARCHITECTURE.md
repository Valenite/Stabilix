# Neuro-Stabilizer platform prototype

## Current implementation

The workspace contains a static HTML/CSS/JavaScript prototype only. It includes role-based interface previews (patient, family/caregiver, doctor), a seeded synthetic event history, in-browser filters and charts, event details, notification acknowledgements, doctor notes, CSV export, and a browser notification permission prompt. Local demo changes are stored in the current browser's `localStorage`.

The role switcher is an interface preview. It is not authentication or an access-control boundary. Do not enter real patient information. No device, backend, database, or push notification service is connected. Device connection labels and patient records shown in this prototype are synthetic and are covered by the persistent SIMULATED DATA banner.

## Recommended production architecture

```text
ESP32 device ── HTTPS + per-device credential ──> API gateway / ingestion service
                                                     │ validate schema, timestamp,
                                                     │ replay window and ownership
                                                     ▼
                                              Event processing queue
                                                     │
                        ┌────────────────────────────┴───────────────────────────┐
                        ▼                                                        ▼
                 PostgreSQL                                             Notification worker
            event + consent + roles                                 in-app / push delivery
                        │                                                        │
                        └── authorized API + SSE/WebSocket updates ────────────┘
                                              │
                                 Web app with managed identity provider
```

### Suggested service boundaries

- **Identity:** managed OIDC provider with MFA options and secure, `HttpOnly`, `Secure`, `SameSite` session cookies. Keep role and patient relationships server-side.
- **API:** TypeScript with Fastify or NestJS; validate all request/response payloads with a shared schema (for example, Zod or JSON Schema). Never put device credentials or backend secrets in browser code.
- **Database:** PostgreSQL for users, patient profiles, explicit consent grants, device registry, events, acknowledgements, notes, notification deliveries, and immutable access audit records. Encrypt backups and apply retention rules.
- **Device ingestion:** per-device rotating credentials; HTTPS; timestamp and replay checks; device-to-patient authorization; rate limits; idempotency key; strict numeric bounds. Store raw accelerometer samples only if deliberately added to the contract and consented to.
- **Event handling:** validate and persist before notifying. Treat `possible_tremor` as a device-generated event label, never a diagnosis. Preserve event source, sensor quality, processing version, and received time.
- **Live updates:** server-sent events for dashboard updates; a notification worker for optional web push. Push permission must be explicitly requested in the browser and delivery state reported by the backend.
- **Authorization:** enforce patient, caregiver and assigned-doctor access on every API request and subscription. Patient consent grants should be revocable and audited. UI role selection must never grant access.
- **Privacy controls:** export and deletion workflows, consent history, session revocation, audit review, and clear retention policy. Use synthetic records in development and competition demos.

## Example API outline

- `POST /v1/device-events` — authenticated ESP32 event ingestion.
- `GET /v1/patients/:patientId/events?from=&to=` — authorized event history.
- `GET /v1/patients/:patientId/stream` — authorized SSE updates.
- `POST /v1/events/:eventId/acknowledgements` — record recipient and timestamp.
- `GET/POST /v1/patients/:patientId/notes` — doctor notes, with assigned-doctor authorization and author metadata.
- `GET /v1/devices/:deviceId/status` — server-derived last-seen and reported sensor state.
- `GET /v1/notifications` and `POST /v1/push-subscriptions` — authenticated notification centre and push registration.

## Example event contract

```json
{
  "event_id": "device-generated-idempotency-key",
  "device_id": "NS_DEVICE_001",
  "event_type": "possible_tremor",
  "timestamp": "2026-11-28T14:32:10Z",
  "frequency_hz": 5.4,
  "duration_seconds": 18,
  "intensity_estimate": 0.72,
  "sensor_quality": "good",
  "firmware_version": "0.1.0"
}
```

`patient_id` should be bound to the authenticated device registry on the server rather than trusted from the payload. The 4–7 Hz region is an experimental parameter only and is not a universal clinical threshold.

## Running

Open `index.html` in a browser or serve the `outputs` directory with a static web server. A static server is recommended for browser notification permission behavior. Backend-dependent features require the production services above; the current UI explicitly reports the prototype limitations.
