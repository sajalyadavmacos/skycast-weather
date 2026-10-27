# Skycast

Skycast is a personal weather dashboard with secure accounts, saved places, recent searches, a seven-day forecast, and an AI weather assistant with optional voice input and spoken replies.

## Requirements

- Node.js 20 or newer
- npm
- An OpenAI API key for AI assistant replies (weather forecasts work without it)

## Run locally

```sh
npm install
cp .env.example .env
```

Add an OpenAI or OpenRouter API key to `.env` to enable the assistant. For OpenRouter, use an OpenAI-compatible endpoint and a model available in your OpenRouter account:

```dotenv
OPENAI_API_KEY=your_key_here
# Or:
OPENROUTER_API_KEY=your_openrouter_key_here
OPENAI_BASE_URL=https://openrouter.ai/api/v1
OPENAI_MODEL=openrouter/free
```

If both keys are present, the OpenRouter key is used. Keep `.env` private and never commit API keys.

Then start the server and open the printed local URL:

```sh
npm start
```

Do not open `skycast.html` directly from your file browser; signup and the dashboard require the server running at the local URL.

The `.env` file and SQLite database are excluded from Git. Do not put API keys in `skycast.html` or commit them. Set `NODE_ENV=production` when deploying over HTTPS so the session cookie is marked Secure. If using a trusted TLS-terminating reverse proxy, set `TRUST_PROXY=1`.

## Features

- Email/password accounts with per-user favorites, recent searches, and temperature-unit preferences
- Passwords hashed with Node's scrypt; random opaque session tokens are stored as hashes in SQLite
- Authenticated weather and air-quality lookups from Open-Meteo
- AI responses use the signed-in user's latest forecast; the OpenAI key is used only by the server
- Browser speech recognition and speech synthesis where supported
- Responsive layout, input validation, same-origin checks, and per-process sign-in/assistant request limits

Weather services require an internet connection. Voice recognition availability depends on the browser and its permissions. The assistant is unavailable until `OPENAI_API_KEY` is configured.

## Data and deployment notes

SQLite data is written to `./data/skycast.sqlite` by default; set `DATABASE_PATH` to change it. Back up that file to preserve accounts and preferences. For a public production deployment, use HTTPS, a persistent private volume for SQLite, a trusted proxy configuration if applicable, and operational controls for account recovery, monitoring, backups, and rate limiting across multiple server instances.
