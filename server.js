require('dotenv').config()

const crypto = require('node:crypto')
const path = require('node:path')
const { promisify } = require('node:util')
const express = require('express')
const Database = require('better-sqlite3')

const app = express()
const port = Number(process.env.PORT) || 3000
const databasePath = path.resolve(process.env.DATABASE_PATH || './data/skycast.sqlite')
const scrypt = promisify(crypto.scrypt)
const sessionDurationMs = 14 * 24 * 60 * 60 * 1000
const openMeteoBase = 'https://api.open-meteo.com/v1/forecast'
const aiApiKey = process.env.OPENROUTER_API_KEY || process.env.OPENAI_API_KEY
const aiBaseUrl = process.env.OPENAI_BASE_URL || 'https://api.openai.com/v1'
const openAiModel = process.env.OPENAI_MODEL || 'gpt-4o-mini'

require('node:fs').mkdirSync(path.dirname(databasePath), { recursive: true })
const db = new Database(databasePath)
db.pragma('journal_mode = WAL')
db.pragma('foreign_keys = ON')
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    password_salt TEXT NOT NULL,
    unit TEXT NOT NULL DEFAULT 'celsius' CHECK (unit IN ('celsius', 'fahrenheit')),
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions(expires_at);
  CREATE TABLE IF NOT EXISTS favorites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    place TEXT NOT NULL,
    latitude REAL NOT NULL,
    longitude REAL NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE UNIQUE INDEX IF NOT EXISTS favorites_user_place_idx
    ON favorites(user_id, lower(place));
  CREATE TABLE IF NOT EXISTS recent_searches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    place TEXT NOT NULL,
    searched_at INTEGER NOT NULL,
    UNIQUE(user_id, place)
  );
  CREATE INDEX IF NOT EXISTS recent_searches_user_time_idx
    ON recent_searches(user_id, searched_at DESC);
  CREATE TABLE IF NOT EXISTS latest_forecasts (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    forecast_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  );
`)

const loginAttempts = new Map()
const chatRequests = new Map()

app.disable('x-powered-by')
if (process.env.TRUST_PROXY === '1') app.set('trust proxy', 1)
app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-src https://www.openstreetmap.org; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
  })
  next()
})
app.use(express.json({ limit: '16kb' }))
app.use('/api', (req, res, next) => {
  if (['POST', 'PATCH', 'PUT'].includes(req.method) &&
      (!req.body || typeof req.body !== 'object' || Array.isArray(req.body))) {
    return next(apiError(400, 'Request body must be a JSON object.'))
  }
  next()
})

function asyncRoute(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next)
}

function apiError(status, message) {
  const error = new Error(message)
  error.status = status
  return error
}

function parseCookies(header = '') {
  return Object.fromEntries(header.split(';').map((part) => {
    const separator = part.indexOf('=')
    if (separator < 0) return ['', '']
    return [part.slice(0, separator).trim(), part.slice(separator + 1).trim()]
  }).filter(([key]) => key))
}

function cookieOptions(maxAge) {
  return [
    `skycast_session=${maxAge ? encodeURIComponent(maxAge.token) : ''}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAge ? Math.floor(maxAge.maxAge / 1000) : 0}`,
    ...(process.env.NODE_ENV === 'production' ? ['Secure'] : [])
  ].join('; ')
}

function createSession(userId, res) {
  const token = crypto.randomBytes(32).toString('base64url')
  const expiresAt = Date.now() + sessionDurationMs
  db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
    .run(crypto.createHash('sha256').update(token).digest('hex'), userId, expiresAt)
  res.setHeader('Set-Cookie', cookieOptions({ token, maxAge: sessionDurationMs }))
}

function requireSameOrigin(req, res, next) {
  const origin = req.get('origin')
  if (origin) {
    let parsedOrigin
    try {
      parsedOrigin = new URL(origin)
    } catch {
      return next(apiError(403, 'Request origin is not allowed'))
    }
    if (parsedOrigin.host !== req.get('host') || parsedOrigin.protocol !== `${req.protocol}:`) {
      return next(apiError(403, 'Request origin is not allowed'))
    }
  }
  next()
}

app.use('/api', (req, res, next) => {
  if (['POST', 'PATCH', 'PUT', 'DELETE'].includes(req.method)) return requireSameOrigin(req, res, next)
  next()
})

app.use('/api', (req, res, next) => {
  const token = parseCookies(req.headers.cookie).skycast_session
  if (!token) return next()
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex')
  const session = db.prepare(`
    SELECT users.id, users.email, users.unit
    FROM sessions JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ? AND sessions.expires_at > ?
  `).get(tokenHash, Date.now())
  if (session) {
    req.user = session
    req.sessionTokenHash = tokenHash
  } else {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash)
  }
  next()
})

function getProfile(userId) {
  const user = db.prepare('SELECT id, email, unit FROM users WHERE id = ?').get(userId)
  if (!user) throw apiError(401, 'Not authenticated')
  const favorites = db.prepare(`
    SELECT id, place, latitude AS lat, longitude AS lon
    FROM favorites WHERE user_id = ? ORDER BY created_at DESC
  `).all(userId)
  const recentSearches = db.prepare(`
    SELECT place FROM recent_searches WHERE user_id = ?
    ORDER BY searched_at DESC LIMIT 8
  `).all(userId).map((row) => row.place)
  return { id: user.id, email: user.email, preferences: { unit: user.unit }, favorites, recentSearches }
}

function requireUser(req, res, next) {
  if (!req.user) return next(apiError(401, 'Not authenticated'))
  next()
}

const dummySalt = 'skycast-dummy-salt'
const dummyHash = Buffer.alloc(64)

function getAttempts(map, key, windowMs) {
  const now = Date.now()
  const record = map.get(key)
  if (!record || record.resetAt <= now) {
    const fresh = { count: 0, resetAt: now + windowMs }
    map.set(key, fresh)
    return fresh
  }
  return record
}

app.post('/api/auth/register', asyncRoute(async (req, res) => {
  const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase() : ''
  const password = typeof req.body.password === 'string' ? req.body.password : ''
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    throw apiError(400, 'Enter a valid email address.')
  }
  if (password.length < 8 || password.length > 128) {
    throw apiError(400, 'Password must be between 8 and 128 characters.')
  }
  const salt = crypto.randomBytes(16).toString('hex')
  const passwordHash = await scrypt(password, salt, 64)
  let result
  try {
    result = db.prepare(`
      INSERT INTO users (email, password_hash, password_salt, created_at)
      VALUES (?, ?, ?, ?)
    `).run(email, passwordHash.toString('hex'), salt, Date.now())
  } catch (error) {
    if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') throw apiError(409, 'An account with that email already exists.')
    throw error
  }
  createSession(result.lastInsertRowid, res)
  res.status(201).json(getProfile(result.lastInsertRowid))
}))

app.post('/api/auth/login', asyncRoute(async (req, res) => {
  const key = req.ip
  const attempts = getAttempts(loginAttempts, key, 15 * 60 * 1000)
  if (attempts.count >= 10) throw apiError(429, 'Too many sign-in attempts. Try again in 15 minutes.')
  const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase() : ''
  const password = typeof req.body.password === 'string' ? req.body.password : ''
  if (email.length > 254 || password.length > 128) {
    attempts.count += 1
    throw apiError(401, 'Email or password is incorrect.')
  }
  const user = db.prepare('SELECT id, email, unit, password_hash, password_salt FROM users WHERE email = ?').get(email)
  const hash = await scrypt(password, user?.password_salt || dummySalt, 64)
  const expected = user ? Buffer.from(user.password_hash, 'hex') : dummyHash
  const passwordMatches = expected.length === hash.length && crypto.timingSafeEqual(expected, hash)
  if (!user || !passwordMatches) {
    attempts.count += 1
    throw apiError(401, 'Email or password is incorrect.')
  }
  loginAttempts.delete(key)
  createSession(user.id, res)
  res.json(getProfile(user.id))
}))

app.post('/api/auth/logout', (req, res) => {
  if (req.sessionTokenHash) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(req.sessionTokenHash)
  res.setHeader('Set-Cookie', cookieOptions(null))
  res.json({ ok: true })
})

app.get('/api/me', requireUser, (req, res) => res.json(getProfile(req.user.id)))

app.patch('/api/preferences', requireUser, (req, res) => {
  const unit = req.body.unit
  if (!['celsius', 'fahrenheit'].includes(unit)) throw apiError(400, 'Choose Celsius or Fahrenheit.')
  db.prepare('UPDATE users SET unit = ? WHERE id = ?').run(unit, req.user.id)
  res.json(getProfile(req.user.id))
})

app.post('/api/favorites', requireUser, (req, res) => {
  const { place, lat, lon } = req.body
  if (typeof place !== 'string' || !place.trim() || place.length > 120 ||
      !Number.isFinite(lat) || !Number.isFinite(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180) {
    throw apiError(400, 'A valid place and coordinates are required.')
  }
  const count = db.prepare('SELECT COUNT(*) AS count FROM favorites WHERE user_id = ?').get(req.user.id).count
  if (count >= 20) throw apiError(400, 'You can save up to 20 places.')
  db.prepare(`
    INSERT INTO favorites (user_id, place, latitude, longitude, created_at)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT DO NOTHING
  `).run(req.user.id, place.trim(), lat, lon, Date.now())
  res.json(getProfile(req.user.id))
})

app.delete('/api/favorites/:id', requireUser, (req, res) => {
  if (!/^\d+$/.test(req.params.id)) throw apiError(400, 'Invalid saved place.')
  db.prepare('DELETE FROM favorites WHERE id = ? AND user_id = ?').run(Number(req.params.id), req.user.id)
  res.json(getProfile(req.user.id))
})

async function fetchJson(url, serviceName) {
  let response
  try {
    response = await fetch(url, { signal: AbortSignal.timeout(12000) })
  } catch (error) {
    console.error(`${serviceName} request failed`, {
      host: new URL(url).host,
      code: error?.cause?.code || error?.code,
      message: error?.cause?.message || error?.message
    })
    throw apiError(502, `${serviceName} is temporarily unavailable. Please try again.`)
  }
  if (!response.ok) {
    console.error(`${serviceName} returned HTTP ${response.status}`, { host: new URL(url).host })
    throw apiError(502, `${serviceName} returned an error. Please try again.`)
  }
  return response.json()
}

async function resolvePlace(body) {
  const hasCoordinates = Number.isFinite(body.lat) && Number.isFinite(body.lon)
  if (hasCoordinates) {
    const { lat, lon } = body
    if (lat < -90 || lat > 90 || lon < -180 || lon > 180) {
      throw apiError(400, 'Enter a city or allow a valid device location.')
    }
    let place = typeof body.place === 'string' && body.place.trim() ? body.place.trim().slice(0, 120) : 'Current location'
    if (place === 'Current location') {
      const params = new URLSearchParams({ latitude: String(lat), longitude: String(lon), language: 'en', format: 'json' })
      try {
        const result = await fetchJson(`https://geocoding-api.open-meteo.com/v1/reverse?${params}`, 'Location lookup')
        const match = result.results?.[0]
        if (match) place = [...new Set([match.name, match.admin1, match.country].filter(Boolean))].join(', ')
      } catch (error) {
        if (error.status !== 502) throw error
      }
    }
    return { lat, lon, place }
  }
  if (typeof body.place === 'string' && body.place.trim()) {
    const params = new URLSearchParams({ name: body.place.trim(), count: '1', language: 'en', format: 'json' })
    const data = await fetchJson(`https://geocoding-api.open-meteo.com/v1/search?${params}`, 'Place search')
    const result = data.results?.[0]
    if (!result) throw apiError(404, 'We could not find that place. Check the spelling and try again.')
    const locality = [result.name, result.admin1, result.country].filter(Boolean)
    return { lat: result.latitude, lon: result.longitude, place: [...new Set(locality)].join(', ') }
  }
  throw apiError(400, 'Enter a city or allow a valid device location.')
}

app.post('/api/weather', requireUser, asyncRoute(async (req, res) => {
  const location = await resolvePlace(req.body)
  const params = new URLSearchParams({
    latitude: String(location.lat),
    longitude: String(location.lon),
    timezone: 'auto',
    forecast_days: '7',
    current: 'temperature_2m,relative_humidity_2m,apparent_temperature,is_day,precipitation,weather_code,wind_speed_10m,uv_index,surface_pressure,visibility,wind_direction_10m',
    daily: 'temperature_2m_max,temperature_2m_min,weather_code,uv_index_max,precipitation_sum,sunrise,sunset,precipitation_probability_max,wind_speed_10m_max',
    hourly: 'temperature_2m,precipitation_probability,weather_code,wind_speed_10m'
  })
  const [weather, air] = await Promise.all([
    fetchJson(`${openMeteoBase}?${params}`, 'Weather service'),
    fetchJson(`https://air-quality-api.open-meteo.com/v1/air-quality?${new URLSearchParams({
      latitude: String(location.lat),
      longitude: String(location.lon),
      timezone: 'auto',
      forecast_days: '7',
      current: 'pm2_5,pm10,us_aqi',
      hourly: 'pm2_5,pm10,us_aqi'
    })}`, 'Air quality service').catch((error) => {
      if (error.status === 502) return null
      throw error
    })
  ])
  if (!weather.current || !weather.daily) throw apiError(502, 'Weather service returned incomplete forecast data.')
  const forecast = {
    place: location.place,
    coordinates: { lat: location.lat, lon: location.lon },
    timezone: weather.timezone || 'UTC',
    current: weather.current,
    daily: weather.daily,
    air: air ? { current: air.current || null, hourly: air.hourly || null } : null
  }
  const transaction = db.transaction(() => {
    db.prepare(`
      INSERT INTO latest_forecasts (user_id, forecast_json, updated_at)
      VALUES (?, ?, ?)
      ON CONFLICT(user_id) DO UPDATE SET forecast_json = excluded.forecast_json, updated_at = excluded.updated_at
    `).run(req.user.id, JSON.stringify(forecast), Date.now())
    db.prepare(`
      INSERT INTO recent_searches (user_id, place, searched_at) VALUES (?, ?, ?)
      ON CONFLICT(user_id, place) DO UPDATE SET searched_at = excluded.searched_at
    `).run(req.user.id, location.place, Date.now())
    db.prepare(`
      DELETE FROM recent_searches WHERE user_id = ? AND id NOT IN (
        SELECT id FROM recent_searches WHERE user_id = ? ORDER BY searched_at DESC LIMIT 8
      )
    `).run(req.user.id, req.user.id)
  })
  transaction()
  res.json(forecast)
}))

app.get('/api/places/suggest', requireUser, asyncRoute(async (req, res) => {
  const query = typeof req.query.q === 'string' ? req.query.q.trim().slice(0, 80) : ''
  if (query.length < 2) return res.json({ results: [] })
  const params = new URLSearchParams({ name: query, count: '5', language: 'en', format: 'json' })
  const data = await fetchJson(`https://geocoding-api.open-meteo.com/v1/search?${params}`, 'Place suggestions')
  const results = (data.results || []).map((result) => ({
    name: result.name,
    admin1: result.admin1 || '',
    country: result.country || '',
    countryCode: result.country_code || '',
    latitude: result.latitude,
    longitude: result.longitude
  }))
  res.json({ results })
}))

function isRateLimitedChat(userId) {
  const attempts = getAttempts(chatRequests, String(userId), 60 * 1000)
  if (attempts.count >= 10) return true
  attempts.count += 1
  return false
}

app.post('/api/chat', requireUser, asyncRoute(async (req, res) => {
  if (isRateLimitedChat(req.user.id)) throw apiError(429, 'Please wait a moment before asking another question.')
  const question = typeof req.body.question === 'string' ? req.body.question.trim() : ''
  if (!question || question.length > 500) throw apiError(400, 'Ask a question of up to 500 characters.')
  if (!aiApiKey) throw apiError(503, 'The AI assistant is not configured yet. Add an AI API key to your local .env file.')
  const savedForecast = db.prepare('SELECT forecast_json FROM latest_forecasts WHERE user_id = ?').get(req.user.id)
  if (!savedForecast) throw apiError(400, 'Search for a city first so the assistant can use its weather forecast.')
  const forecast = JSON.parse(savedForecast.forecast_json)
  let response
  try {
    response = await fetch(`${aiBaseUrl}/chat/completions`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${aiApiKey}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        model: openAiModel,
        temperature: 0.4,
        max_tokens: 350,
        messages: [
          {
            role: 'system',
            content: 'You are Skycast, a concise weather assistant. Answer questions about the currently selected location using only the supplied latest forecast. The selected location is authoritative: use its exact place name and coordinates, and never substitute London, Delhi, or any other location unless that location is explicitly present in the supplied forecast. If the user asks about a different city, tell them to search for that city first. Do not claim the forecast guarantees future conditions. If a question is unrelated to weather, politely say you can help with weather questions. Never present yourself as an emergency alert service; recommend official local alerts for hazardous weather. Keep answers accessible and under 120 words.'
          },
          {
            role: 'user',
            content: `Selected location: ${forecast.place}\nSelected coordinates: latitude ${forecast.coordinates.lat}, longitude ${forecast.coordinates.lon}\nLatest weather forecast data (JSON): ${JSON.stringify(forecast)}\n\nQuestion: ${question}`
          }
        ]
      }),
      signal: AbortSignal.timeout(20000)
    })
  } catch {
    throw apiError(502, 'The AI assistant could not be reached. Please try again.')
  }
  if (!response.ok) {
    if (response.status === 401 || response.status === 403) {
      console.error(`AI provider rejected the configured credential (HTTP ${response.status}).`)
      throw apiError(502, 'The AI assistant is unavailable because its server credential needs attention.')
    }
    console.error(`AI provider returned HTTP ${response.status}.`)
    throw apiError(502, 'The AI assistant could not answer right now. Please try again.')
  }
  const data = await response.json()
  const choice = data.choices?.[0]
  const rawContent = choice?.message?.content ?? choice?.text
  const answer = typeof rawContent === 'string'
    ? rawContent.trim()
    : Array.isArray(rawContent)
      ? rawContent.map((part) => typeof part === 'string' ? part : part?.text || '').join('').trim()
      : ''
  if (!answer) {
    console.error('AI provider returned no text content.', {
      provider: aiBaseUrl,
      model: openAiModel,
      responseId: data.id,
      finishReason: choice?.finish_reason,
      responseError: data.error?.code || data.error?.type
    })
    throw apiError(502, 'The AI assistant returned an empty response. Please try again.')
  }
  res.json({ answer })
}))

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'skycast.html')))
app.get('/farm.html', (req, res) => res.sendFile(path.join(__dirname, 'farm.html')))
app.use('/api', (req, res) => res.status(404).json({ error: 'API endpoint not found.' }))
app.use((error, req, res, next) => {
  if (res.headersSent) return next(error)
  const status = Number.isInteger(error.status) ? error.status : 500
  if (status >= 500) console.error(error)
  res.status(status).json({ error: status >= 500 ? 'Something went wrong. Please try again.' : error.message })
})

const sessionCleanup = setInterval(() => {
  db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(Date.now())
  for (const [key, attempt] of loginAttempts) if (attempt.resetAt <= Date.now()) loginAttempts.delete(key)
  for (const [key, attempt] of chatRequests) if (attempt.resetAt <= Date.now()) chatRequests.delete(key)
}, 60 * 60 * 1000)
sessionCleanup.unref()

app.listen(port, '0.0.0.0', () => {
  console.log(`Skycast is running at http://localhost:${port}`)
  if (!aiApiKey) console.warn('No AI API key is set; the weather assistant will be unavailable.')
})
