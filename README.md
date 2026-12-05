# Neuro-Stabilizer — Connected Tremor Monitoring Platform

**Tagline:** *Beyond Tremors, Towards Triumph.*

A connected monitoring and support platform designed around patients experiencing hand tremors, their family caregivers, and registered doctors.

> **Responsible Technology Notice:** Neuro-Stabilizer is a student-developed wearable concept, **not a clinically validated medical device**. The ~4–7 Hz range is an experimental detection parameter, and all demo dataset records are synthetic.

## Deploy to Vercel (via GitHub)

1. Push the contents of this folder to a GitHub repository.
2. Go to [vercel.com](https://vercel.com), click **Add New → Project**, and import your GitHub repository.
3. Keep **Framework Preset: Other** and **Root Directory: `./`** (or whichever subfolder contains `vercel.json`), then click **Deploy**.
4. Once live, open `https://<your-project>.vercel.app/qr` (or click **📱 QR Code** in the navigation bar) to view and download a permanent QR code that works on any device, anywhere.

## Project Files

- `index.html` — Single-page frontend (Public Landing, Sign-In / Registration, `/admin` Passcode Gate, Patient/Family/Doctor Dashboards, Live QR Modal)
- `api/index.py` — Vercel Python Serverless Function entrypoint
- `server.py` — Backend API, SQLite persistence, stateless HMAC session tokens, and local HTTP server
- `qr_gen.py` — Pure-Python ISO/IEC 18004 QR code generator (SVG & PNG)
- `vercel.json` — Vercel routing configuration (`/api/*` serverless + SPA routes)
- `assets/` — Brand mark, wearable glove illustration, and telemetry reference visual
