// Order storage: Postgres when DATABASE_URL is set, otherwise a local JSON file (dev only; not durable on hosts with ephemeral disks).
import { readFileSync, writeFileSync, existsSync, renameSync } from 'node:fs'

const COLS = ['id', 'ref', 'secret_hash', 'status', 'shop', 'name', 'phone', 'addr', 'insta', 'geo', 'features', 'notes', 'amount', 'base_amount',
  'method', 'utr', 'screenshot', 'admin_note', 'ip', 'ua', 'created_at', 'updated_at', 'expires_at', 'claimed_at', 'verified_at', 'attempts', 'events', 'rzp_order_id', 'rzp_payment_id', 'wa_sent', 'stage']
const jsonCol = (c) => c === 'features' || c === 'attempts' || c === 'events'

export async function openStore() {
  if (process.env.DATABASE_URL) return pgStore()
  return fileStore(process.env.DATA_FILE || './orders.json')
}

async function pgStore() {
  const { default: pg } = await import('pg')
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL === 'off' ? false : { rejectUnauthorized: false }, max: 4 })
  await pool.query(`create table if not exists rovs_orders (
    id text primary key, ref text unique not null, secret_hash text not null, status text not null,
    shop text, name text, phone text, addr text, insta text, geo text, features jsonb default '[]', notes text,
    amount numeric(10,2) not null, base_amount numeric(10,2) not null, method text, utr text, screenshot boolean default false,
    admin_note text, ip text, ua text, created_at timestamptz not null, updated_at timestamptz not null,
    expires_at timestamptz, claimed_at timestamptz, verified_at timestamptz)`)
  await pool.query('create index if not exists rovs_orders_created on rovs_orders (created_at desc)')
  await pool.query("alter table rovs_orders add column if not exists attempts jsonb default '[]'")
  await pool.query("alter table rovs_orders add column if not exists events jsonb default '[]'")
  await pool.query('alter table rovs_orders add column if not exists rzp_order_id text, add column if not exists rzp_payment_id text, add column if not exists wa_sent boolean default false')
  await pool.query("alter table rovs_orders add column if not exists stage text default ''")
  const row = (r) => r && { ...r, amount: Number(r.amount), base_amount: Number(r.base_amount) }
  return {
    kind: 'postgres',
    async insert(o) { const k = COLS.filter((c) => o[c] !== undefined); await pool.query(`insert into rovs_orders (${k.join(',')}) values (${k.map((_, i) => '$' + (i + 1)).join(',')})`, k.map((c) => jsonCol(c) ? JSON.stringify(o[c] ?? []) : o[c])) },
    async get(id) { return row((await pool.query('select * from rovs_orders where id=$1', [id])).rows[0]) },
    async update(id, patch) { const k = Object.keys(patch); if (!k.length) return; await pool.query(`update rovs_orders set ${k.map((c, i) => `${c}=$${i + 2}`).join(',')} where id=$1`, [id, ...k.map((c) => jsonCol(c) ? JSON.stringify(patch[c] ?? []) : patch[c])]) },
    async list(limit = 500) { return (await pool.query('select * from rovs_orders order by created_at desc limit $1', [limit])).rows.map(row) },
    async byRzpOrder(rid) { return row((await pool.query('select * from rovs_orders where rzp_order_id=$1', [rid])).rows[0]) },
    async amountTaken(amount, since) { return (await pool.query("select 1 from rovs_orders where amount=$1 and created_at>$2 and status not in ('expired','cancelled') limit 1", [amount, since])).rowCount > 0 },
  }
}

function fileStore(file) {
  let rows = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : []
  const save = () => { writeFileSync(file + '.tmp', JSON.stringify(rows, null, 1)); renameSync(file + '.tmp', file) }
  return {
    kind: 'file',
    async insert(o) { rows.push({ ...o }); save() },
    async get(id) { const r = rows.find((x) => x.id === id); return r && { ...r } },
    async update(id, patch) { const r = rows.find((x) => x.id === id); if (r) { Object.assign(r, patch); save() } },
    async list(limit = 500) { return [...rows].sort((a, b) => (a.created_at < b.created_at ? 1 : -1)).slice(0, limit) },
    async byRzpOrder(rid) { const r = rows.find((x) => x.rzp_order_id === rid); return r && { ...r } },
    async amountTaken(amount, since) { return rows.some((r) => r.amount === amount && r.created_at > since && !['expired', 'cancelled'].includes(r.status)) },
  }
}
