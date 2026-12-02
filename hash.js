// Usage: node hash.js <password>  ->  prints an ADMIN_PASS_HASH value (scrypt). Keep the password itself out of the repo.
import crypto from 'node:crypto'
const pass = process.argv[2]
if (!pass) { console.error('usage: node hash.js <password>'); process.exit(1) }
const salt = crypto.randomBytes(16)
console.log(`scrypt$${salt.toString('hex')}$${crypto.scryptSync(pass, salt, 32).toString('hex')}`)
