// Rovs Productions order + payment-tracking API (no card data, no UPI PINs: customers pay in their own UPI app).
import http from 'node:http'
import crypto from 'node:crypto'
import { openStore } from './store.js'

const PORT = Number(process.env.PORT || 8790)
const VPA = process.env.VPA || '7355757202@hdfc'
const PRICE = Number(process.env.PRICE || 8000)
const MIN_AMOUNT = Number(process.env.MIN_AMOUNT || 5000)
const ADMIN_PHONE = process.env.ADMIN_PHONE || ''
const ADMIN_PASS_HASH = process.env.ADMIN_PASS_HASH || '' // scrypt$<saltHex>$<hashHex>, made with `npm run hash`
const SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex')
const ORIGINS = (process.env.ALLOWED_ORIGINS || 'https://rovsengine-ai.github.io,http://localhost:8765,http://127.0.0.1:8765').split(',')
const PAY_WINDOW_MIN = 60
const RZP_KEY_ID = process.env.RAZORPAY_KEY_ID || ''
const RZP_KEY_SECRET = process.env.RAZORPAY_KEY_SECRET || ''
const RZP_WEBHOOK_SECRET = process.env.RAZORPAY_WEBHOOK_SECRET || ''
// WhatsApp alert to the admin via CallMeBot (free): WA_PHONE = 91XXXXXXXXXX, WA_APIKEY from CallMeBot.
const WA_PHONE = process.env.WA_PHONE || ''
const WA_APIKEY = process.env.WA_APIKEY || ''
const FEATURES = ['live_rates', 'catalogue', 'orders', 'rate_alerts', 'gold_scheme', 'old_gold', 'repair', 'billing', 'khata', 'ai_chat', 'hindi', 'video_call', 'custom_order', 'offers', 'loyalty', 'certificates']

// Apps for other businesses: starting price by business plus a price per feature. Keep in step with PRICES in the main site's index.html.
const PRICES = {"base": {"Restaurant or sweets": 8000, "Salon or spa": 8000, "Clinic or pharmacy": 9000, "Coaching or school": 9000, "Clothing or boutique": 8000, "Grocery or retail": 8000, "Other": 10000}, "feat": {"catalogue": 1000, "orders": 2000, "booking": 2000, "payments": 2000, "delivery": 2500, "billing": 2000, "khata": 1500, "alerts": 1000, "offers": 500, "loyalty": 1000, "staff": 1000, "login": 1000, "records": 1500, "chat": 2500, "admin": 1500, "lang": 500}}

// Where the app itself is, set by us in the admin page. '' = not started. Separate from the payment status.
const STAGES = ['', 'building', 'delivered', 'closed']

const store = await openStore()
console.log(`[api] razorpay=${RZP_KEY_ID && RZP_KEY_SECRET ? RZP_KEY_ID.slice(0, 9) : 'off'} whatsapp=${WA_PHONE && WA_APIKEY ? 'on' : 'off'}`)
console.log(`[api] store=${store.kind} origins=${ORIGINS.join(' ')} admins=${process.env.ADMINS || ADMIN_PHONE ? "configured" : "NOT configured"}`)

/* ---------- helpers ---------- */
const now = () => new Date().toISOString()
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex')
const clean = (v, max) => String(v ?? '').replace(/[\u0000-\u0008\u000B-\u001F\u007F‪-‮⁦-⁩]/g, '').trim().slice(0, max)
const eq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y) }
const sign = (data) => { const p = Buffer.from(JSON.stringify(data)).toString('base64url'); return p + '.' + crypto.createHmac('sha256', SECRET).update(p).digest('base64url') }
const unsign = (tok) => {
  const [p, s] = String(tok || '').split('.'); if (!p || !s) return null
  if (!eq(s, crypto.createHmac('sha256', SECRET).update(p).digest('base64url'))) return null
  try { const d = JSON.parse(Buffer.from(p, 'base64url').toString()); return d.exp > Date.now() ? d : null } catch { return null }
}
// ADMINS = JSON list [{"name":"ROVS","phone":"9xxxxxxxxx","hash":"scrypt$..."}]; falls back to ADMIN_PHONE + ADMIN_PASS_HASH.
const ADMINS = (() => { try { const a = JSON.parse(process.env.ADMINS || '[]'); if (Array.isArray(a) && a.length) return a } catch (e) { console.error('[api] bad ADMINS json') } return ADMIN_PHONE ? [{ name: 'Admin', phone: ADMIN_PHONE, hash: ADMIN_PASS_HASH }] : [] })()
function checkPassword(pass, stored = ADMIN_PASS_HASH) {
  const [alg, salt, hash] = String(stored || '').split('$'); if (alg !== 'scrypt' || !salt || !hash) return false
  return eq(crypto.scryptSync(String(pass), Buffer.from(salt, 'hex'), 32).toString('hex'), hash)
}
// simple in-memory rate limiter
const hits = new Map()
const limited = (key, max, windowMs) => { const t = Date.now(), a = (hits.get(key) || []).filter((x) => t - x < windowMs); a.push(t); hits.set(key, a); return a.length > max }
setInterval(() => { const t = Date.now(); for (const [k, a] of hits) if (!a.some((x) => t - x < 3600e3)) hits.delete(k) }, 600e3).unref()

const ipOf = (req) => clean((req.headers['x-forwarded-for'] || '').split(',')[0] || req.socket.remoteAddress, 64)
function send(res, code, body, extra = {}) {
  const isStr = typeof body === 'string'
  res.writeHead(code, { 'content-type': isStr ? 'text/plain; charset=utf-8' : 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY', ...extra })
  res.end(isStr ? body : JSON.stringify(body))
}
const readJson = (req) => new Promise((resolve, reject) => {
  let n = 0; const chunks = []
  req.on('data', (c) => { n += c.length; if (n > 16384) { reject(Object.assign(new Error('too large'), { code: 413 })); req.destroy() } else chunks.push(c) })
  req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {}) } catch { reject(Object.assign(new Error('bad json'), { code: 400 })) } })
  req.on('error', reject)
})
const publicOrder = (o) => ({ id: o.id, ref: o.ref, status: o.status, amount: o.amount, vpa: VPA, expiresAt: o.expires_at })
const adminOrder = (o) => { const { secret_hash, ...rest } = o; return rest }

async function expireIfDue(o) {
  if (o && o.status === 'awaiting_payment' && o.expires_at && new Date(o.expires_at) < new Date()) { await store.update(o.id, { status: 'expired', updated_at: now() }); o.status = 'expired' }
  return o
}
const newRef = () => 'RP' + crypto.randomBytes(4).toString('hex').toUpperCase().slice(0, 7)

/* ---------- Razorpay + WhatsApp ---------- */
async function rzp(path, body) {
  const r = await fetch('https://api.razorpay.com/v1' + path, { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Basic ' + Buffer.from(RZP_KEY_ID + ':' + RZP_KEY_SECRET).toString('base64') }, body: JSON.stringify(body) })
  const d = await r.json().catch(() => ({})); if (!r.ok) throw Object.assign(new Error(d.error?.description || 'Razorpay error'), { rzp: true })
  return d
}
const FEAT_NAMES = { live_rates: 'Live rates', catalogue: 'Catalogue', orders: 'Orders', rate_alerts: 'Rate alerts', gold_scheme: 'Gold scheme', old_gold: 'Old gold', repair: 'Repair', billing: 'Billing', khata: 'Khata', ai_chat: 'AI chat', hindi: 'Hindi', video_call: 'Video call', custom_order: 'Custom order', offers: 'Offers', loyalty: 'Loyalty', certificates: 'Certificates' }
Object.assign(FEAT_NAMES, { booking: 'Booking', payments: 'Online payments', delivery: 'Delivery tracking', alerts: 'Notifications', staff: 'Staff accounts', login: 'Customer login', records: 'Records and reports', chat: 'AI chat', admin: 'Admin panel', lang: 'Hindi or regional language' })
async function notifyPaid(o) {
  if (!WA_PHONE || !WA_APIKEY || o.wa_sent) return
  const f = (o.features || []).map((k) => FEAT_NAMES[k] || k).join(', ') || '—'
  const text = [`✅ *New paid order ${o.ref}*`, `Amount: ₹${o.amount} (${o.method || 'upi'})`, o.rzp_payment_id ? `Razorpay: ${o.rzp_payment_id}` : o.utr ? `UTR: ${o.utr}` : '',
    `Shop: ${o.shop}`, `Owner: ${o.name}`, `Phone: +91 ${o.phone}`, `Address: ${o.addr}`, o.insta ? `Instagram: @${o.insta}` : '', o.geo ? `Map: ${o.geo}` : '', `Features: ${f}`, o.notes ? `Notes: ${o.notes}` : ''].filter(Boolean).join('\n')
  try {
    const r = await fetch(`https://api.callmebot.com/whatsapp.php?phone=${encodeURIComponent(WA_PHONE)}&apikey=${encodeURIComponent(WA_APIKEY)}&text=${encodeURIComponent(text)}`)
    if (r.ok) await store.update(o.id, { wa_sent: true }); else console.error('[wa] status', r.status)
  } catch (e) { console.error('[wa]', e.message) }
}
async function markRzpPaid(o, paymentId) {
  if (o.status === 'verified') return o
  const t = now(), patch = { status: 'verified', method: 'razorpay', rzp_payment_id: paymentId, verified_at: t, claimed_at: o.claimed_at || t, updated_at: t }
  await store.update(o.id, patch); const u = { ...o, ...patch }; notifyPaid(u); return u
}

/* ---------- routes ---------- */
async function route(req, res, url) {
  const p = url.pathname, m = req.method
  if (p === '/api/health') return send(res, 200, { ok: true, store: store.kind, razorpay: !!(RZP_KEY_ID && RZP_KEY_SECRET) })
  // Razorpay webhook (backup confirmation if the customer closes the page right after paying)
  if (m === 'POST' && p === '/api/razorpay/webhook') {
    const raw = await new Promise((ok, bad) => { const c = []; let n = 0; req.on('data', (x) => { n += x.length; if (n > 1e6) req.destroy(); else c.push(x) }); req.on('end', () => ok(Buffer.concat(c))); req.on('error', bad) })
    if (!RZP_WEBHOOK_SECRET || !eq(crypto.createHmac('sha256', RZP_WEBHOOK_SECRET).update(raw).digest('hex'), req.headers['x-razorpay-signature'] || '')) return send(res, 401, { error: 'bad signature' })
    let ev; try { ev = JSON.parse(raw.toString()) } catch { return send(res, 400, { error: 'bad json' }) }
    const pay = ev.payload?.payment?.entity
    if (['payment.captured', 'order.paid'].includes(ev.event) && pay?.order_id) { const o = await store.byRzpOrder(pay.order_id); if (o && Math.round(o.amount * 100) === pay.amount) await markRzpPaid(o, pay.id) }
    return send(res, 200, { ok: true })
  }

  // create order
  if (m === 'POST' && p === '/api/orders') {
    if (limited('o:' + ipOf(req), 40, 3600e3)) return send(res, 429, { error: 'Too many orders from this network. Please try later or WhatsApp us.' })
    const b = await readJson(req)
    const o = { shop: clean(b.shop, 50), name: clean(b.name, 50), phone: clean(b.phone, 10).replace(/\D/g, ''), addr: clean(b.addr, 300), insta: clean(b.insta, 60).replace(/^@+/, ''), geo: clean(b.geo, 80), notes: clean(b.notes, b.kind === 'custom' ? 1100 : 600) }
    if (!o.shop || !o.name || o.addr.length < 5) return send(res, 400, { error: 'Please fill shop, owner name and address.' })
    if (!/^[6-9]\d{9}$/.test(o.phone)) return send(res, 400, { error: 'Enter a valid 10-digit mobile number.' })
    if (o.geo && !/^https:\/\/maps\.google\.com\/\?q=-?\d+\.\d+,-?\d+\.\d+$/.test(o.geo)) o.geo = ''
    const custom = b.kind === 'custom', allowed = custom ? Object.keys(PRICES.feat) : FEATURES
    const features = Array.isArray(b.features) ? [...new Set(b.features.map(String).filter((f) => allowed.includes(f)))] : []
    let base = PRICE
    if (custom) {
      // the price always comes from our own list; the page only tells us what it showed, so we never charge a different total
      const type = String(b.type || '')
      if (!Object.hasOwn(PRICES.base, type) || !features.length) return send(res, 400, { error: 'Choose your business and at least one feature.' })
      base = PRICES.base[type] + features.reduce((n, f) => n + PRICES.feat[f], 0)
      if (Number(b.amount) !== base) return send(res, 409, { error: 'Our prices have changed. Please refresh the page to see the new total.' })
      o.notes = clean(`App for: ${type}. ${o.notes}`, 1200)
    } else if (b.amount != null && Number(b.amount) !== PRICE) { const v = Math.round(Number(b.amount) * 100) / 100; if (!(v >= MIN_AMOUNT && v <= PRICE)) return send(res, 400, { error: 'Please check the amount and try again.' }); base = v }
    // Charge the exact amount. Shaving paise made SBI and other apps reject the payment
    // ("exceeded the bank limit") even for ₹1. Orders are matched by the ref in the UPI note + UTR.
    const amount = base
    const secret = crypto.randomBytes(18).toString('base64url'), t = now()
    const order = { id: crypto.randomUUID(), ref: newRef(), secret_hash: sha(secret), status: 'awaiting_payment', ...o, features, amount, base_amount: base, screenshot: false, events: [{ t, type: 'order_created', detail: '' }],
      ip: ipOf(req), ua: clean(req.headers['user-agent'], 200), created_at: t, updated_at: t, expires_at: new Date(Date.now() + PAY_WINDOW_MIN * 60e3).toISOString() }
    await store.insert(order)
    return send(res, 201, { ...publicOrder(order), token: secret })
  }

  // customer order actions
  const om = p.match(/^\/api\/orders\/([0-9a-f-]{36})(?:\/(claim|cancel|renew|attempt|event|rzp|rzp-verify))?$/)
  if (om) {
    const o = await expireIfDue(await store.get(om[1]))
    const b = m === 'POST' ? await readJson(req) : {}
    const tok = m === 'GET' ? url.searchParams.get('token') : b.token
    if (!o || !tok || !eq(sha(String(tok)), o.secret_hash)) return send(res, 404, { error: 'Order not found.' })
    if (m === 'GET' && !om[2]) return send(res, 200, publicOrder(o))
    if (m !== 'POST') return send(res, 405, { error: 'Method not allowed' })
    if (om[2] === 'claim') {
      if (['verified', 'rejected', 'cancelled'].includes(o.status)) return send(res, 409, { error: 'This order is already ' + o.status + '.' })
      const utr = clean(b.utr, 12).replace(/\D/g, '')
      if (utr && utr.length !== 12) return send(res, 400, { error: 'UTR must be 12 digits.' })
      if (!utr && !b.screenshot) return send(res, 400, { error: 'Add the UTR or confirm you will send a screenshot.' })
      // the same UTR can't be used to claim two orders
      if (utr && (await store.list(5000)).some((x) => x.id !== o.id && x.utr === utr && x.status !== 'rejected')) return send(res, 409, { error: 'This UTR is already used on another order. Please check the 12-digit number in your UPI app.' })
      const t = now()
      await store.update(o.id, { status: 'claimed', utr: utr || null, screenshot: !!b.screenshot, method: clean(b.method, 20) || null, claimed_at: t, updated_at: t })
      return send(res, 200, { ...publicOrder(o), status: 'claimed' })
    }
    if (om[2] === 'rzp') {
      if (!RZP_KEY_ID || !RZP_KEY_SECRET) return send(res, 503, { error: 'Card / Razorpay payment is not switched on yet. Please pay by UPI below.' })
      if (['verified', 'rejected', 'cancelled'].includes(o.status)) return send(res, 409, { error: 'This order is already ' + o.status + '.' })
      let rid = o.rzp_order_id
      if (!rid) { const r = await rzp('/orders', { amount: Math.round(o.amount * 100), currency: 'INR', receipt: o.ref, notes: { ref: o.ref, shop: o.shop, phone: o.phone } }); rid = r.id; await store.update(o.id, { rzp_order_id: rid, updated_at: now() }) }
      return send(res, 200, { key: RZP_KEY_ID, orderId: rid, amount: Math.round(o.amount * 100), ref: o.ref, name: o.name, phone: o.phone, shop: o.shop })
    }
    if (om[2] === 'rzp-verify') {
      const pid = clean(b.razorpay_payment_id, 40), sig = clean(b.razorpay_signature, 128)
      if (!o.rzp_order_id || !pid || !eq(crypto.createHmac('sha256', RZP_KEY_SECRET).update(o.rzp_order_id + '|' + pid).digest('hex'), sig)) return send(res, 400, { error: 'Payment could not be verified. If money was deducted, WhatsApp us your order number.' })
      const u = await markRzpPaid(o, pid)
      return send(res, 200, { ...publicOrder(u), status: 'verified' })
    }
    if (om[2] === 'attempt') {
      const app = clean(b.app, 24) || 'upi'
      const prev = Array.isArray(o.attempts) ? o.attempts : []
      const attempts = [...prev, { app, at: now() }].slice(-12)
      await store.update(o.id, { attempts, updated_at: now() })
      return send(res, 200, { ok: true })
    }
    if (om[2] === 'event') {
      if (limited('e:' + o.id, 60, 3600e3)) return send(res, 429, { error: 'slow down' })
      const type = clean(b.type, 40).replace(/[^a-z0-9_:-]/gi, ''); if (!type) return send(res, 400, { error: 'type' })
      const events = [...(Array.isArray(o.events) ? o.events : []), { t: now(), type, detail: clean(b.detail, 120) }].slice(-60)
      await store.update(o.id, { events, updated_at: now() })
      return send(res, 200, { ok: true })
    }
    if (om[2] === 'cancel') { if (o.status === 'awaiting_payment') await store.update(o.id, { status: 'cancelled', updated_at: now() }); return send(res, 200, { ok: true }) }
    if (om[2] === 'renew') {
      if (!['awaiting_payment', 'expired'].includes(o.status)) return send(res, 409, { error: 'Order can no longer be renewed.' })
      const exp = new Date(Date.now() + PAY_WINDOW_MIN * 60e3).toISOString()
      await store.update(o.id, { status: 'awaiting_payment', expires_at: exp, updated_at: now() })
      return send(res, 200, { ...publicOrder(o), status: 'awaiting_payment', expiresAt: exp })
    }
  }

  // admin login
  if (m === 'POST' && p === '/api/admin/login') {
    const ip = ipOf(req)
    if (limited('l:' + ip, 6, 15 * 60e3)) return send(res, 429, { error: 'Too many attempts. Try again in 15 minutes.' })
    const b = await readJson(req)
    const phone = clean(b.phone, 24).replace(/\D/g, '').slice(-10)
    await new Promise((r) => setTimeout(r, 300 + crypto.randomInt(300)))
    const who = ADMINS.find((a) => eq(phone, String(a.phone)))
    if (!who || !checkPassword(b.password, who.hash)) return send(res, 401, { error: 'Wrong phone number or PIN.' })
    console.log(`[api] admin login: ${who.name}`)
    return send(res, 200, { token: sign({ role: 'admin', name: who.name, exp: Date.now() + 12 * 3600e3 }), name: who.name })
  }

  if (p.startsWith('/api/admin/')) {
    const auth = (req.headers.authorization || '').replace(/^Bearer /, '')
    const s = unsign(auth); if (!s || s.role !== 'admin') return send(res, 401, { error: 'Please log in again.' })
    if (m === 'GET' && p === '/api/admin/orders') {
      const rows = await Promise.all((await store.list(1000)).map(expireIfDue))
      return send(res, 200, { orders: rows.map(adminOrder), vpa: VPA, features: FEATURES, stages: STAGES })
    }
    const am = p.match(/^\/api\/admin\/orders\/([0-9a-f-]{36})$/)
    if (m === 'POST' && am) {
      const b = await readJson(req), o = await store.get(am[1]); if (!o) return send(res, 404, { error: 'Not found' })
      const patch = { updated_at: now() }
      if (b.status) { if (!['verified', 'rejected', 'claimed', 'awaiting_payment'].includes(b.status)) return send(res, 400, { error: 'Bad status' }); patch.status = b.status; if (b.status === 'verified') patch.verified_at = now() }
      if (b.stage != null) { if (!STAGES.includes(b.stage)) return send(res, 400, { error: 'Bad stage' }); patch.stage = b.stage }
      if (b.admin_note != null) patch.admin_note = clean(b.admin_note, 500)
      if (b.status) patch.admin_note = ((patch.admin_note ?? o.admin_note ?? '') + ` [${b.status} by ${s.name || 'admin'}]`).trim().slice(-500)
      await store.update(o.id, patch)
      if (patch.status === 'verified') notifyPaid({ ...o, ...patch })
      return send(res, 200, adminOrder({ ...o, ...patch }))
    }
    if (m === 'GET' && p === '/api/admin/export.csv') {
      const rows = await store.list(5000), cols = ['created_at', 'ref', 'status', 'amount', 'base_amount', 'utr', 'screenshot', 'method', 'shop', 'name', 'phone', 'addr', 'insta', 'geo', 'features', 'notes', 'admin_note', 'claimed_at', 'verified_at', 'rzp_payment_id', 'stage']
      // neutralise spreadsheet formula injection
      const cell = (v) => { let s = Array.isArray(v) ? v.join('; ') : v == null ? '' : v instanceof Date ? v.toISOString() : String(v); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"' }
      return send(res, 200, [cols.join(','), ...rows.map((r) => cols.map((c) => cell(r[c])).join(','))].join('\r\n'), { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="rovs-orders.csv"' })
    }
  }
  return send(res, 404, { error: 'Not found' })
}

http.createServer(async (req, res) => {
  const origin = req.headers.origin
  if (origin && ORIGINS.includes(origin)) res.setHeader('access-control-allow-origin', origin), res.setHeader('vary', 'origin')
  if (req.method === 'OPTIONS') {
    if (!origin || !ORIGINS.includes(origin)) return send(res, 403, { error: 'Origin not allowed' })
    res.writeHead(204, { 'access-control-allow-methods': 'GET,POST', 'access-control-allow-headers': 'content-type,authorization', 'access-control-max-age': '600' }); return res.end()
  }
  if (origin && !ORIGINS.includes(origin)) return send(res, 403, { error: 'Origin not allowed' })
  try { await route(req, res, new URL(req.url, 'http://x')) }
  catch (e) { if (e.rzp) { console.error('[rzp]', e.message); return send(res, 502, { error: 'Online payment is unavailable right now. Please pay by UPI below.' }) } const code = e.code === 413 || e.code === 400 ? e.code : 500; if (code === 500) console.error(e); send(res, code, { error: code === 500 ? 'Server error. Please WhatsApp us.' : e.message }) }
}).listen(PORT, () => console.log(`[api] listening on ${PORT}`))
