let $ , $$
// Hold init until the UIGG framework (ui.gg CDN) is ready.
function whenUigg(cb) {
    if (window.Uigg && typeof window.Uigg.$ === 'function') { cb(); return }
    const t = setInterval(() => {
        if (window.Uigg && typeof window.Uigg.$ === 'function') { clearInterval(t); cb() }
    }, 20)
    // Fallback error if the CDN never loads.
    setTimeout(() => {
        if (!window.Uigg) {
            try { Uigg.alert('UI framework failed to load (ui.gg CDN unreachable).') }
            catch { alert('UI framework failed to load (ui.gg CDN unreachable).') }
        }
    }, 5000)
}

const enc = (s) => new TextEncoder().encode(s)
const dec = (u8) => new TextDecoder().decode(u8)
const MAX_FILE = 48 * 1024 * 1024  // AES-GCM framing + metadata headroom
const MAX_TEXT = 96 * 1024
const MAX_VOICE_MS = 3 * 60 * 1000  // hard cap on a stuck mic
const FILE_MAGIC = new Uint8Array([0x42, 0x46, 0x31, 0x01])
const POLL_PAGE = 40
const POLL_IDLE = 3000
const POLL_BUSY = 1200
const rndHex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('')

let key = null
let room = ''
let cid = ''
let displayName = ''
let since = 0
let online = 0
let dead = false
let idle = 0
// Skip our own optimistic messages echoed back by poll().
const seenMid = new Set()
// Deduplicate messages by their server sequence index `i`, so a manual history
// pull never re-renders messages already shown live.
const seenI = new Set()
function markSent(mid) {
    seenMid.add(mid)
    if (seenMid.size > 1000) {
        for (const m of Array.from(seenMid).slice(0, 500)) seenMid.delete(m)
    }
}
let warm = false
let loadingLi = null
const sfx = {
    _play(f) {
        try {
            const a = new Audio(f)
            a.volume = 0.5
            a.play().catch(() => {})
        } catch {}
    },
    send() { this._play('send.mp3') },
    recv() { this._play('receive.mp3') },
    end() { this._play('end.mp3') },
    del() { this._play('delete.mp3') },
}

function init() {
    $ = window.Uigg.$
    $$ = window.Uigg.$$
const chatEl = document.querySelector('chat')
const logoEl = document.querySelector('.logo')
const copyBtn = $('chat-title .ico-copy')
const chatMsg = $('chat-message')
const chatTitle = $('chat-title h3')
const chatControl = $('chat-control aside')
const sendBtn = $('chat-control .ico-arrow-enter')
const fileInput = $('chat-tool .ico-folder-empty input')
const clearBtn = $('chat-title .ico-delete')
const exitBtn = $('chat-title .ico-arrow-out')
const attachBox = $('chat-attachments')
const pendingFiles = []
const objectUrls = new Set()
// Current 24-char woven token (room+secret).
let currentToken = ''

// Stable per-device nickname (persisted in localStorage).
const CFG_KEY = 'bubble:config'
const NICK_LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
function genRandomNick() {
    const L = NICK_LETTERS[crypto.getRandomValues(new Uint8Array(1))[0] % 26]
    const num = String(crypto.getRandomValues(new Uint8Array(2))[0] % 1000).padStart(3, '0')
    return L + num
}
function loadConfig() {
    try { return JSON.parse(localStorage.getItem(CFG_KEY) || '{}') } catch { return {} }
}
function saveConfig(cfg) {
    try { localStorage.setItem(CFG_KEY, JSON.stringify(cfg)) } catch {}
}
function getDeviceNick() {
    const cfg = loadConfig()
    if (cfg.name) return cfg.name
    cfg.name = genRandomNick()
    saveConfig(cfg)
    return cfg.name
}
// Woven token = room(12) + secret(12) interleaved; lives only in the URL #fragment.
const TOKEN_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
function randStr(n) {
    const out = new Array(n)
    const buf = crypto.getRandomValues(new Uint8Array(n))
    for (let i = 0; i < n; i++) out[i] = TOKEN_CHARS[buf[i] % 62]
    return out.join('')
}
function makeToken() {
    const room = randStr(12)
    const secret = randStr(12)
    let t = ''
    for (let i = 0; i < 3; i++) t += room.slice(i * 4, i * 4 + 4) + secret.slice(i * 4, i * 4 + 4)
    return { room, secret, token: t }
}
function parseToken(tok) {
    if (!tok || tok.length !== 24) return null
    if (!/^[A-Za-z0-9]{24}$/.test(tok)) return null
    const room = tok.slice(0, 4) + tok.slice(8, 12) + tok.slice(16, 20)
    const secret = tok.slice(4, 8) + tok.slice(12, 16) + tok.slice(20, 24)
    return { room, secret }
}
function shareUrl(tok) {
    return location.origin + location.pathname + '#' + tok
}
if (copyBtn) copyBtn.addEventListener('click', async () => {
    if (!currentToken) return
    const url = shareUrl(currentToken)
    try {
        await navigator.clipboard.writeText(url)
        Uigg.alert('Invitation link copied')
    } catch {
        Uigg.alert('Copy failed: ' + url)
    }
})

function fatal(msg) {
    Uigg.alert(msg)
}
if (!window.crypto || !crypto.subtle) {
    fatal('WebCrypto is unavailable. Please access via https:// or localhost. Plain http on a local network IP is not supported.')
    throw new Error('no secure context')
}

function bytesToB64(u8) {
    let s = ''
    for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000))
    return btoa(s)
}
function b64ToBytes(b64) {
    const s = atob(b64)
    const out = new Uint8Array(s.length)
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i)
    return out
}
async function deriveKey(pass, roomName) {
    const km = await crypto.subtle.importKey('raw', enc(pass), 'PBKDF2', false, ['deriveBits'])
    const bits = await crypto.subtle.deriveBits(
        { name: 'PBKDF2', salt: enc('ephchat|' + roomName), iterations: 200000, hash: 'SHA-256' },
        km, 256)
    return crypto.subtle.importKey('raw', bits, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt'])
}
async function seal(bytes) {
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes))
    const out = new Uint8Array(12 + ct.length)
    out.set(iv, 0)
    out.set(ct, 12)
    return out
}
async function unseal(packed) {
    if (packed.byteLength < 28) throw new Error('invalid ciphertext')
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: packed.subarray(0, 12) }, key, packed.subarray(12)))
}
async function sealChunk(bytes) {
    return seal(bytes)
}
async function decryptFileResponse(response) {
    if (!response.body) return { packed: new Uint8Array(await response.arrayBuffer()) }
    const reader = response.body.getReader()
    let pending = new Uint8Array(0)
    let ended = false
    const append = (chunk) => {
        if (!chunk || chunk.length === 0) return
        const next = new Uint8Array(pending.length + chunk.length)
        next.set(pending)
        next.set(chunk, pending.length)
        pending = next
    }
    const fill = async (need) => {
        while (!ended && pending.length < need) {
            const part = await reader.read()
            if (part.done) ended = true
            else append(part.value)
        }
        return pending.length >= need
    }
    const take = async (count) => {
        if (!(await fill(count))) throw new Error('truncated file')
        const out = pending.subarray(0, count)
        pending = pending.subarray(count)
        return out
    }
    const head = await take(FILE_MAGIC.length)
    if (!head.every((v, i) => v === FILE_MAGIC[i])) {
        // Legacy: whole response is one AES-GCM record.
        const rest = []
        if (head.length) rest.push(head)
        if (pending.length) { rest.push(pending); pending = new Uint8Array(0) }
        while (!ended) {
            const part = await reader.read()
            if (part.done) { ended = true; break }
            rest.push(part.value)
        }
        const total = rest.reduce((n, b) => n + b.length, 0)
        const packed = new Uint8Array(total)
        let at = 0
        for (const b of rest) { packed.set(b, at); at += b.length }
        return { packed }
    }
    let meta = null
    const parts = []
    while (true) {
        if (!(await fill(4))) break
        const frameHead = await take(4)
        const frameLen = new DataView(frameHead.buffer, frameHead.byteOffset, 4).getUint32(0)
        if (frameLen < 28 || frameLen > 1024 * 1024) throw new Error('invalid file frame')
        const plain = await unseal(await take(frameLen))
        if (meta === null) {
            if (plain.length < 4) throw new Error('invalid file metadata')
            const metaLen = new DataView(plain.buffer, plain.byteOffset, plain.byteLength).getUint32(0)
            if (metaLen <= 0 || metaLen > plain.length - 4) throw new Error('invalid file metadata')
            meta = JSON.parse(dec(plain.subarray(4, 4 + metaLen)))
            parts.push(plain.subarray(4 + metaLen))
        } else {
            parts.push(plain)
        }
    }
    if (meta === null) throw new Error('empty file')
    return { meta, blob: new Blob(parts, { type: meta.type || 'application/octet-stream' }) }
}
async function api(body) {
    const ctrl = new AbortController()
    const timer = setTimeout(() => ctrl.abort(), 20000)
    let r
    try {
        r = await fetch(location.pathname, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(body),
            signal: ctrl.signal,
        })
    } catch (e) {
        clearTimeout(timer)
        if (e.name === 'AbortError') throw new Error('request timed out (20s) — possibly blocked by firewall/WAF or server unresponsive')
        throw e
    }
    clearTimeout(timer)
    if (!r.ok) throw new Error('http ' + r.status)
    return r.json()
}
async function apiRaw(query, bytes) {
    // Raw-binary upload: meta in query, ciphertext in body; nothing in the room file.
    const ctrl = new AbortController()
    const timer = setTimeout(() => ctrl.abort(), 60000)
    let r
    try {
        r = await fetch(location.pathname + '?' + new URLSearchParams(query).toString(), {
            method: 'POST',
            headers: { 'content-type': 'application/octet-stream' },
            body: bytes || new Uint8Array(0),
            signal: ctrl.signal,
        })
    } catch (e) {
        clearTimeout(timer)
        if (e.name === 'AbortError') throw new Error('transfer timed out (60s)')
        throw e
    }
    clearTimeout(timer)
    if (!r.ok) throw new Error('http ' + r.status)
    return r
}
// Force scroll to the newest message. Called on append, on composer focus, and
// when the soft keyboard resizes the viewport.
function scroll() {
    requestAnimationFrame(() => { chatMsg.scrollTop = chatMsg.scrollHeight })
}
// Called when new content is appended.
function bump() {
    scroll()
}
// Mobile soft keyboard: opening/closing it resizes the message viewport without
// a normal window resize. Re-pin to the newest message so the tail isn't pushed
// out of view while typing.
if (window.visualViewport) {
    window.visualViewport.addEventListener('resize', scroll)
} else {
    window.addEventListener('resize', scroll)
}
// Focusing the composer re-pins to the bottom.
chatControl.addEventListener('focus', scroll)
// Build a message bubble's DOM (li + aside) WITHOUT inserting it.
function makeBubble(mine, who) {
    const li = document.createElement('li')
    if (mine) li.className = 'mine'
    const cite = document.createElement('cite')
    const b = document.createElement('b')
    b.textContent = who || 'anon'
    const span = document.createElement('span')
    span.textContent = new Date().toLocaleTimeString()
    cite.appendChild(b)
    cite.appendChild(span)
    const aside = document.createElement('aside')
    li.appendChild(cite)
    li.appendChild(aside)
    return { li, aside }
}
// Append a live bubble to the bottom of the conversation.
function bubble(mine, who) {
    const { li, aside } = makeBubble(mine, who)
    chatMsg.appendChild(li)
    bump()
    return aside
}
function sys(text) {
    const li = document.createElement('li')
    li.className = 'system'
    const aside = document.createElement('aside')
    aside.textContent = text
    li.appendChild(aside)
    chatMsg.appendChild(li)
    bump()
    return li
}
function abbrName(n) {
    const dot = n.lastIndexOf('.')
    const ext = dot > 0 ? n.slice(dot) : ''
    if (n.length <= 16) return n
    return n.slice(0, 10) + '…' + ext
}
async function renderFile(aside, packed) {
    if (packed.byteLength < 4) throw new Error('invalid file metadata')
    const metaLen = new DataView(packed.buffer, packed.byteOffset, packed.byteLength).getUint32(0)
    if (metaLen <= 0 || metaLen > packed.byteLength - 4) throw new Error('invalid file metadata')
    const meta = JSON.parse(dec(packed.subarray(4, 4 + metaLen)))
    const blob = new Blob([packed.subarray(4 + metaLen)], { type: meta.type || 'application/octet-stream' })
    return renderBlob(aside, meta, blob)
}
function renderBlob(aside, meta, blob) {
    const url = URL.createObjectURL(blob)
    objectUrls.add(url)
    aside.textContent = ''
    const type = meta.type || ''
    if (type.startsWith('image/')) {
        const img = document.createElement('img')
        img.src = url
        img.alt = meta.name
        img.addEventListener('load', scroll)
        img.addEventListener('error', scroll)
        aside.appendChild(img)
    } else if (type.startsWith('audio/')) {
        const audio = document.createElement('audio')
        audio.src = url
        audio.controls = true
        audio.addEventListener('loadeddata', scroll)
        // Unsupported codec -> fall back to a download link.
        audio.addEventListener('error', () => {
            const a = document.createElement('a')
            a.className = 'file-btn'
            a.href = url
            a.download = meta.name || 'voice'
            const ic = document.createElement('i')
            ic.className = 'ico ico-muzak'
            const sp = document.createElement('span')
            sp.textContent = 'Download voice message'
            a.appendChild(ic)
            a.appendChild(sp)
            aside.textContent = ''
            aside.appendChild(a)
        })
        aside.appendChild(audio)
    } else if (type.startsWith('video/')) {
        const video = document.createElement('video')
        video.src = url
        video.controls = true
        video.addEventListener('loadeddata', scroll)
        aside.appendChild(video)
    } else {
        const a = document.createElement('a')
        a.className = 'file-btn'
        a.href = url
        a.download = meta.name
        const ic = document.createElement('i')
        ic.className = 'ico ico-file'
        const sp = document.createElement('span')
        sp.textContent = abbrName(meta.name)
        sp.title = meta.name
        a.appendChild(ic)
        a.appendChild(sp)
        aside.appendChild(a)
    }
    bump()
}
function revokeObjectUrls() {
    for (const url of objectUrls) URL.revokeObjectURL(url)
    objectUrls.clear()
}
// Render a decoded envelope into an (already created) aside.
async function renderEnv(aside, env) {
    if (env.k === 'text') {
        renderText(aside, env.v)
        return
    }
    if (env.k === 'fmeta') {
        // fmeta = reference to a blob; fetch the ciphertext.
        aside.textContent = 'Downloading…'
        try {
            const r = await apiRaw({ a: 'fetch', room, fid: env.fid, cid })
            const decoded = await decryptFileResponse(r)
            if (decoded.packed) await renderFile(aside, await unseal(decoded.packed))
            else await renderBlob(aside, decoded.meta, decoded.blob)
        } catch {
            aside.textContent = 'File download failed'
        }
    }
}
async function deliver(msg) {
    // Reserve this index before any async work so a concurrent history pull
    // can't render the same message twice.
    if (seenI.has(msg.i)) return
    seenI.add(msg.i)
    let env
    try {
        env = JSON.parse(dec(await unseal(b64ToBytes(msg.p))))
    } catch {
        sys('One message could not be decrypted (password mismatch)')
        return
    }
    // Skip our own echoed message.
    if (env.mid && seenMid.has(env.mid)) return
    if (env.mid) seenMid.add(env.mid)
    const aside = bubble(env.cid === cid, env.name)
    await renderEnv(aside, env)
    if (!warm && env.cid !== cid) sfx.recv()
}
// Manually pull chat history. By default history is NOT fetched on join; this is
// the only way to load it. Older messages are inserted at the top in chronological
// (time) order and deduplicated against messages already shown live.
let historyLoading = false
async function loadHistory() {
    if (historyLoading || !room) return
    historyLoading = true
    const tip = sys('Loading history…')
    try {
        const hist = []
        let s = 0
        // Page from the beginning; advance `s` past the highest index seen.
        while (true) {
            const r = await api({ a: 'poll', room, since: s, cid, limit: POLL_PAGE })
            if (r.gone) break
            for (const m of (r.msgs || [])) {
                if (m.i > s) s = m.i
                if (seenI.has(m.i)) continue
                hist.push(m)
            }
            if (!r.more) break
        }
        // Build in ascending order, then prepend as one batch (oldest at top).
        const lis = []
        for (const m of hist) {
            if (seenI.has(m.i)) continue
            seenI.add(m.i) // reserve before the async render
            let env
            try { env = JSON.parse(dec(await unseal(b64ToBytes(m.p)))) } catch { seenI.delete(m.i); continue }
            if (env.mid && seenMid.has(env.mid)) continue // our own echo
            const { li, aside } = makeBubble(env.cid === cid, env.name)
            await renderEnv(aside, env)
            if (env.mid) seenMid.add(env.mid)
            lis.push(li)
        }
        if (lis.length) chatMsg.prepend(...lis)
    } catch {
        sys('Failed to load history')
    } finally {
        tip.remove()
        historyLoading = false
    }
}
async function loop() {
    while (!dead) {
        try {
            const r = await api({ a: 'poll', room, since, cid, limit: POLL_PAGE })
            if (r.gone) {
                sessionDestroyed('Room closed', 'This room is no longer available.')
                return
            }
            if (typeof r.online === 'number') {
                online = r.online
                chatTitle.textContent = online + ' online'
            }
            if (typeof r.seq === 'number' && r.seq < since) {
                chatMsg.innerHTML = ''
                revokeObjectUrls()
                since = 0
                // Server sequence restarts from 1 after a clear; drop stale
                // reservations so re-used indices are not skipped as duplicates.
                seenI.clear()
                sys('Chat history has been cleared')
            }
            const msgs = r.msgs || []
            idle = msgs.length ? 0 : idle + 1
            for (const m of msgs) {
                await deliver(m)
                since = Math.max(since, m.i)
            }
            // Paginated: yield between pages so a long backlog can't freeze the UI.
            if (r.more) {
                await new Promise((res) => setTimeout(res, 0))
                continue
            }
            if (loadingLi) { loadingLi.remove(); loadingLi = null }
            warm = false
        } catch {
            // transient network error: keep calm and poll again
        }
        await new Promise((r) => setTimeout(r, idle > 6 ? POLL_IDLE : POLL_BUSY))
    }
}
async function post(env) {
    const payload = bytesToB64(await seal(enc(JSON.stringify(Object.assign({ cid, name: displayName }, env)))))
    const r = await api({ a: 'post', room, payload, cid, mid: env.mid })
    since = Math.max(since, r.i)
    return r
}
function serializeEditor() {
    const out = []
    chatControl.childNodes.forEach((node) => {
        if (node.nodeType === 3) out.push(node.textContent)
        else if (node.nodeName === 'BR') out.push('\n')
        else if (node.nodeName === 'DIV') out.push('\n' + node.textContent)
        else if (node.nodeName === 'S' || (node.nodeName === 'IMG' && node.classList.contains('emot'))) {
            const attr = node.nodeName === 'S' ? (node.getAttribute('style') || '') : (node.getAttribute('src') || '')
            const m = attr.match(/emot\/(\d+)\.svg/)
            if (m) out.push('[[E' + m[1] + ']]')
        }
        // Unknown element (e.g. <p>/<span>) -> recover its text.
        else if (node.nodeType === 1) {
            const t = node.textContent
            if (t) out.push(t)
        }
    })
    return out.join('')
}
function renderText(aside, text) {
    aside.textContent = ''
    const lines = text.split('\n')
    lines.forEach((line, i) => {
        if (i > 0) aside.appendChild(document.createElement('br'))
        const segs = line.split(/(\[\[E\d+\]\])/)
        for (const seg of segs) {
            if (!seg) continue
            const m = seg.match(/^\[\[E(\d+)\]\]$/)
            if (m) {
                const img = document.createElement('img')
                img.className = 'emot'
                img.src = '//ui.gg/lib/emot/' + m[1] + '.svg'
                img.setAttribute('contenteditable', 'false')
                aside.appendChild(img)
            } else {
                aside.appendChild(document.createTextNode(seg))
            }
        }
    })
}
async function send() {
    if (dead) return
    const text = serializeEditor().trim()
    if (enc(text).length > MAX_TEXT) {
        sys('Message is too long (maximum ' + Math.round(MAX_TEXT / 1024) + 'KB)')
        return
    }
    const files = pendingFiles.slice()
    if (!text && files.length === 0) return
    sfx.send()
    chatControl.textContent = ''
    pendingFiles.length = 0
    renderAttachments()
    if (text) {
        const mid = rndHex(crypto.getRandomValues(new Uint8Array(8)))
        markSent(mid)
        const aside = bubble(true, displayName)
        renderText(aside, text)
        try { await post({ k: 'text', v: text, mid }) } catch { sys('Delivery status unknown; the server may still have received the message') }
    }
    for (const f of files) await sendFile(f)
}
async function sendFile(f) {
    if (dead) return
    if (f.size > MAX_FILE) {
        const msg = 'File size exceeded ' + (MAX_FILE / 1048576) + 'MB, Not sent.'
        console.warn('[chat] file rejected: ' + (f.size / 1048576).toFixed(1) + 'MB > limit ' + (MAX_FILE / 1048576) + 'MB')
        sys(msg)
        return
    }
    const aside = bubble(true, displayName)
    const mid = rndHex(crypto.getRandomValues(new Uint8Array(8)))
    const fid = rndHex(crypto.getRandomValues(new Uint8Array(8)))
    markSent(mid)
    aside.textContent = 'Encrypting…'
    try {
        const meta = enc(JSON.stringify({ name: f.name, type: f.type, size: f.size }))
        const firstPrefix = new Uint8Array(4 + meta.length)
        new DataView(firstPrefix.buffer).setUint32(0, meta.length)
        firstPrefix.set(meta, 4)
        const probe = await api({ a: 'fbegin', room, cid, probe: '1', size: 0 })
        // Headroom for framing + request overhead.
        const plainChunk = Math.max(16 * 1024, Math.min(512 * 1024, (probe.chunk | 0) - 8192 - 36))
        const totalPlain = firstPrefix.length + f.size
        const chunks = Math.ceil(totalPlain / plainChunk) || 1
        const encryptedSize = FILE_MAGIC.length + Array.from({ length: chunks }, (_, i) => {
            const plainLen = Math.min(plainChunk, totalPlain - i * plainChunk)
            return 4 + 12 + plainLen + 16
        }).reduce((a, b) => a + b, 0)
        await api({ a: 'fbegin', room, fid, cid, size: encryptedSize })
        // Per-chunk AES-GCM; frame = [uint32 len][IV+ciphertext+tag].
        let plainOffset = 0
        for (let i = 0; i < chunks; i++) {
            const plainLen = Math.min(plainChunk, totalPlain - plainOffset)
            const plain = new Uint8Array(plainLen)
            let at = 0
            if (plainOffset < firstPrefix.length) {
                const n = Math.min(firstPrefix.length - plainOffset, plainLen)
                plain.set(firstPrefix.subarray(plainOffset, plainOffset + n), at)
                at += n
                plainOffset += n
            }
            if (at < plainLen) {
                const fileOffset = Math.max(0, plainOffset - firstPrefix.length)
                plain.set(new Uint8Array(await f.slice(fileOffset, fileOffset + plainLen - at).arrayBuffer()), at)
                plainOffset += plainLen - at
            }
            const encrypted = await sealChunk(plain)
            const frame = new Uint8Array(4 + encrypted.length)
            new DataView(frame.buffer).setUint32(0, encrypted.length)
            frame.set(encrypted, 4)
            aside.textContent = 'Uploading ' + (i + 1) + '/' + chunks
            const upload = i === 0 ? new Uint8Array(FILE_MAGIC.length + frame.length) : frame
            if (i === 0) { upload.set(FILE_MAGIC); upload.set(frame, FILE_MAGIC.length) }
            await apiRaw({ a: 'fpart', room, fid, cid, seq: i }, upload)
        }
        await api({ a: 'fcommit', room, fid, cid })
        // Announce only after the blob is fully stored.
        await post({ k: 'fmeta', fid, size: encryptedSize, mid })
        // Render locally from the original file.
        await renderBlob(aside, { name: f.name, type: f.type }, f)
    } catch (e) {
        console.error('[chat] sendFile failed:', e)
        aside.textContent = 'Delivery status unknown'
    }
}
// Voice memo: record -> sendFile() (reuses the attachment pipeline).
let rec = null          // recorder
let recChunks = []      // chunks
let recStream = null    // mic stream
let recTimer = null     // safety auto-stop
let recEl = null        // mic button
function pickAudioMime() {
    // webm/opus for Chromium/Firefox, mp4/AAC for Safari.
    const cands = ['audio/webm;codecs=opus', 'audio/webm', 'audio/mp4;codecs=aac', 'audio/mp4', 'audio/aac']
    if (typeof MediaRecorder === 'undefined') return ''
    for (const c of cands) if (MediaRecorder.isTypeSupported(c)) return c
    return ''
}
async function toggleRecord() {
    if (dead || !room) return
    // Second click stops (the stop event sends).
    if (rec) { try { rec.stop() } catch {} return }
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
        Uigg.alert('This device/browser does not support audio recording')
        return
    }
    const mime = pickAudioMime()
    if (!mime) { Uigg.alert('Audio recording is not supported in this browser'); return }
    let stream
    try {
        stream = await navigator.mediaDevices.getUserMedia({ audio: true })
    } catch {
        Uigg.alert('Microphone permission denied')
        return
    }
    recStream = stream
    recChunks = []
    let recorder
    try {
        recorder = new MediaRecorder(stream, { mimeType: mime })
    } catch (e) {
        stream.getTracks().forEach((t) => t.stop())
        Uigg.alert('Failed to start recorder: ' + e.message)
        recStream = null
        return
    }
    rec = recorder
    recEl = document.querySelector('.ico-mic')
    recEl && recEl.classList.add('record')
    recorder.addEventListener('dataavailable', (e) => { if (e.data && e.data.size) recChunks.push(e.data) })
    recorder.addEventListener('stop', onRecStop)
    recorder.start()
    // Auto-stop at the hard cap.
    recTimer = setTimeout(() => { try { rec && rec.stop() } catch {} }, MAX_VOICE_MS)
}
// Encode an AudioBuffer to a 16-bit PCM WAV blob. WAV needs no codec and
// plays in every browser's <audio> element, sidestepping the Firefox
// (Opus-in-Ogg/WebM) vs Chrome recording-format incompatibility that would
// otherwise make the receiver fall back to a "Download voice message" link.
function encodeWav(audioBuffer) {
    const numCh = audioBuffer.numberOfChannels
    const sampleRate = audioBuffer.sampleRate
    const frames = audioBuffer.length
    const bytesPerSample = 2
    const blockAlign = numCh * bytesPerSample
    const dataSize = frames * blockAlign
    const out = new ArrayBuffer(44 + dataSize)
    const view = new DataView(out)
    const writeStr = (off, s) => { for (let i = 0; i < s.length; i++) view.setUint8(off + i, s.charCodeAt(i)) }
    writeStr(0, 'RIFF'); view.setUint32(4, 36 + dataSize, true); writeStr(8, 'WAVE')
    writeStr(12, 'fmt '); view.setUint32(16, 16, true); view.setUint16(20, 1, true)
    view.setUint16(22, numCh, true); view.setUint32(24, sampleRate, true)
    view.setUint32(28, sampleRate * blockAlign, true); view.setUint16(32, blockAlign, true)
    view.setUint16(34, 16, true)
    writeStr(36, 'data'); view.setUint32(40, dataSize, true)
    const chans = []
    for (let c = 0; c < numCh; c++) chans.push(audioBuffer.getChannelData(c))
    let off = 44
    for (let i = 0; i < frames; i++) {
        for (let c = 0; c < numCh; c++) {
            let s = Math.max(-1, Math.min(1, chans[c][i]))
            s = s < 0 ? s * 0x8000 : s * 0x7FFF
            view.setInt16(off, s, true)
            off += 2
        }
    }
    return new Blob([out], { type: 'audio/wav' })
}
async function onRecStop() {
    clearTimeout(recTimer); recTimer = null
    if (recStream) { recStream.getTracks().forEach((t) => t.stop()); recStream = null }
    if (recEl) { recEl.classList.remove('record'); recEl = null }
    const mime = (rec && rec.mimeType) || 'audio/webm'
    const rawBlob = new Blob(recChunks, { type: mime })
    recChunks = []
    rec = null
    if (!rawBlob.size) return
    // Normalize to WAV on the sender so Chrome/Firefox/Safari can all play it.
    let blob = rawBlob
    let outMime = mime
    let ext = (mime.includes('mp4') || mime.includes('aac')) ? 'mp4' : (mime.includes('wav') ? 'wav' : 'webm')
    try {
        const AC = window.AudioContext || window.webkitAudioContext
        if (AC) {
            const ac = new AC()
            const decoded = await ac.decodeAudioData(await rawBlob.arrayBuffer())
            blob = encodeWav(decoded)
            outMime = 'audio/wav'
            ext = 'wav'
            if (ac.close) { try { ac.close() } catch {} }
        }
    } catch (e) {
        console.warn('[chat] voice normalization to WAV failed; sending raw ' + mime + ':', e)
    }
    const name = 'voice-' + Date.now() + '.' + ext
    sfx.send()
    await sendFile(new File([blob], name, { type: outMime }))
}
function sessionDestroyed(title, body) {
    dead = true
    sfx.end()
    if (logoEl) logoEl.removeAttribute('hide')
    chatEl.setAttribute('hide', '')
    chatMsg.innerHTML = ''
    revokeObjectUrls()
    seenMid.clear()
    seenI.clear()
    currentToken = ''
    history.replaceState(null, '', location.pathname)
    Uigg.alert((title || '') + (body ? '\n' + body : ''))
}
async function exitRoom() {
    dead = true
    sfx.end()
    // Best-effort leave so the online count drops at once.
    try { await api({ a: 'leave', room, cid }) } catch {}
    cid = ''
    if (logoEl) logoEl.removeAttribute('hide')
    chatEl.setAttribute('hide', '')
    key = null
    room = ''
    since = 0
    chatMsg.innerHTML = ''
    revokeObjectUrls()
    pendingFiles.length = 0
    renderAttachments()
    seenMid.clear()
    seenI.clear()
    currentToken = ''
    chatTitle.textContent = ''
    // drop #token so a refresh won't re-enter
    history.replaceState(null, '', location.pathname)
}
async function startChat() {
    if (logoEl) logoEl.setAttribute('hide', '')
    chatEl.removeAttribute('hide')
    warm = true
    loop()
}
async function enterWithToken(tok) {
    const parsed = parseToken(tok)
    if (!parsed) { Uigg.alert('Invalid invite code: must be a 24-character alphanumeric token'); return false }
    currentToken = tok
    room = parsed.room
    displayName = getDeviceNick()
    try {
        dead = false
        key = await deriveKey(parsed.secret, room)
        const storeKey = 'bubble:cid:' + room
        let stored = ''
        try { stored = localStorage.getItem(storeKey) || '' } catch { }
        cid = stored || rndHex(crypto.getRandomValues(new Uint8Array(6)))
        if (!stored) { try { localStorage.setItem(storeKey, cid) } catch { } }
        const hello = await api({ a: 'hello', room, cid })
        since = (typeof hello.seq === 'number') ? hello.seq : 0
        online = typeof hello.online === 'number' ? hello.online : 0
        chatTitle.textContent = online + ' online'
    } catch (err) {
        sys('Failed to connect to server: ' + err.message)
        return false
    }
    return true
}
async function createRoom() {
    const { token } = makeToken()
    // put token in the address bar
    history.replaceState(null, '', '#' + token)
    const ok = await enterWithToken(token)
    if (ok) {
        startChat()
        const url = shareUrl(token)
        try { await navigator.clipboard.writeText(url) } catch { }
        Uigg.alert('Invitation link copied')
    }
}
if (logoEl) logoEl.addEventListener('click', (e) => {
    e.preventDefault()
    createRoom()
})
// Enter/switch room from the URL #token; also handles hashchange on paste.
async function handleHashChange() {
    const tok = (location.hash || '').replace(/^#/, '').trim()
    if (!tok || !parseToken(tok)) {
        // hash cleared -> leave room
        if (!tok && room) exitRoom()
        return
    }
    if (tok === currentToken) return
    if (room) {
        // Quietly drop current session (keep pasted #token, no end sound).
        dead = true
        try { await api({ a: 'leave', room, cid }) } catch {}
        cid = ''
        key = null
        room = ''
        since = 0
        chatMsg.innerHTML = ''
        revokeObjectUrls()
        pendingFiles.length = 0
        renderAttachments()
        seenMid.clear()
        seenI.clear()
        currentToken = ''
        chatTitle.textContent = ''
    }
    const ok = await enterWithToken(tok)
    if (ok) startChat()
}
handleHashChange()
window.addEventListener('hashchange', handleHashChange)
sendBtn.addEventListener('click', () => send())
// Tap to record, tap again to send.
const micBtn = document.querySelector('.ico-mic')
if (micBtn) micBtn.addEventListener('click', () => toggleRecord())
chatControl.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.ctrlKey) { e.preventDefault(); send() }
    if (e.key === 'Enter' && e.ctrlKey) { e.preventDefault(); document.execCommand('insertLineBreak') }
})
fileInput.addEventListener('change', () => {
    const f = fileInput.files[0]
    fileInput.value = ''
    if (!f) return
    if (f.size > MAX_FILE) {
        const msg = 'File size exceeded ' + (MAX_FILE / 1048576) + 'MB, Not sent.'
        console.warn('[chat] file rejected: ' + (f.size / 1048576).toFixed(1) + 'MB > limit ' + (MAX_FILE / 1048576) + 'MB')
        sys(msg)
        return
    }
    pendingFiles.push(f)
    renderAttachments()
})
// Normalize paste to plain text at the caret: fixes focus loss + dropped text on submit.
function insertPlainText(text) {
    if (!text) return
    const sel = window.getSelection()
    let range
    if (sel && sel.rangeCount > 0) {
        const r = sel.getRangeAt(0)
        if (chatControl.contains(r.commonAncestorContainer)) range = r
    }
    if (!range && savedRange && chatControl.contains(savedRange.commonAncestorContainer)) {
        range = savedRange.cloneRange()
    }
    if (!range) {
        range = document.createRange()
        range.selectNodeContents(chatControl)
        range.collapse(false)
    }
    range.deleteContents()
    const nodes = []
    text.split('\n').forEach((line, i) => {
        if (i > 0) nodes.push(document.createElement('br'))
        nodes.push(document.createTextNode(line))
    })
    nodes.forEach((n) => range.insertNode(n))
    const last = nodes[nodes.length - 1]
    range.setStartAfter(last)
    range.collapse(true)
    sel.removeAllRanges()
    sel.addRange(range)
    savedRange = range.cloneRange()
    chatControl.focus()
}
chatControl.addEventListener('paste', (e) => {
    if (!room) return
    const cd = e.clipboardData || window.clipboardData
    if (!cd || !cd.items) {
        // Legacy path: best-effort plain text.
        const t = cd ? cd.getData('text/plain') : ''
        if (t) { e.preventDefault(); insertPlainText(t) }
        return
    }
    // Image -> attachment pipeline.
    let added = false
    for (const it of cd.items) {
        if (it.kind === 'file' && it.type && it.type.startsWith('image/')) {
            const f = it.getAsFile()
            if (!f) continue
            if (f.size > MAX_FILE) {
                sys('File size exceeded ' + (MAX_FILE / 1048576) + 'MB, Not sent.')
                continue
            }
            const name = f.name || ('screenshot-' + Date.now() + '.png')
            pendingFiles.push(new File([f], name, { type: f.type || 'image/png' }))
            added = true
        }
    }
    if (added) {
        e.preventDefault()
        renderAttachments()
        return
    }
    // Plain text -> insert at caret.
    const text = cd.getData('text/plain')
    if (text) {
        e.preventDefault()
        insertPlainText(text)
    }
})
clearBtn.addEventListener('click', async () => {
    if (!room) return
    if (!(await Uigg.confirm('Are you sure you want to clear the chat history?'))) return
    try {
        await api({ a: 'clear', room, cid })
        chatMsg.innerHTML = ''
        revokeObjectUrls()
        seenI.clear()
        sfx.del()
        sys('Chat history cleared')
    } catch {
        sys('Clear failed')
    }
})
exitBtn.addEventListener('click', async () => {
    if (!room) return
    if (!(await Uigg.confirm('Are you sure you want to leave the room?'))) return
    exitRoom()
})
const burnBtn = document.querySelector('.ico-close')
if (burnBtn) burnBtn.addEventListener('click', async () => {
    if (!room) return
    if (!(await Uigg.confirm('Are you sure you want to destroy the entire room? All messages and files will be permanently deleted, and others will be disconnected immediately.'))) return
    try {
        await api({ a: 'burn', room, cid })
        sessionDestroyed('Room destroyed. All data has been permanently cleared.')
    } catch {
        Uigg.alert('Destruction failed')
    }
})
// Manual history pull (default: history is NOT loaded on join).
const downloadBtn = $('chat-title .ico-download')
if (downloadBtn) downloadBtn.addEventListener('click', () => loadHistory())
// Hover/focus tooltips: show the hovered button's description in the title <cite>.
const chatTitleCite = $('chat-title > cite')
$$('chat-title a.ico').forEach((btn) => {
    const tip = () => { if (chatTitleCite) chatTitleCite.textContent = btn.getAttribute('data-tip') || '' }
    const clear = () => { if (chatTitleCite) chatTitleCite.textContent = '' }
    btn.addEventListener('mouseenter', tip)
    btn.addEventListener('mouseleave', clear)
    btn.addEventListener('focus', tip)
    btn.addEventListener('blur', clear)
})

// Emot panel / lightbox / room list
$$('chat-cont,chat-tip').forEach(el => el.classList.add('anime-fade-in'))
const chatCont = $('chat-cont')
const chatNew = () => scroll()
chatNew()
const emotBtn = $('chat-tool .ico-emot-smile')
const emotTip = $('chat-tool chat-tip')
emotBtn?.addEventListener('click', () => {
    const next = emotBtn.nextElementSibling
    next && (next.style.display = next.style.display === 'block' ? 'none' : 'block')
})
const focusEnd = el => {
    if (!el) return
    const range = document.createRange()
    range.selectNodeContents(el)
    range.collapse(false)
    const sel = window.getSelection()
    sel.removeAllRanges()
    sel.addRange(range)
    el.focus()
}
let savedRange = null
const saveCaret = () => {
    const sel = window.getSelection()
    if (sel && sel.rangeCount > 0) {
        const r = sel.getRangeAt(0)
        if (chatControl && chatControl.contains(r.commonAncestorContainer)) savedRange = r.cloneRange()
    }
}
chatControl.addEventListener('keyup', saveCaret)
chatControl.addEventListener('mouseup', saveCaret)
chatControl.addEventListener('input', saveCaret)
function insertEmot(srcImg) {
    const img = document.createElement('img')
    img.className = 'emot'
    const src = srcImg.getAttribute('src')
    if (src) img.src = src
    img.setAttribute('contenteditable', 'false') // Firefox: keep caret outside
    if (savedRange && chatControl.contains(savedRange.commonAncestorContainer)) {
        savedRange.collapse(true)
        savedRange.insertNode(img)
        savedRange.setStartAfter(img)
        savedRange.collapse(true)
        const sel = window.getSelection()
        sel.removeAllRanges()
        sel.addRange(savedRange)
        savedRange = savedRange.cloneRange()
    } else {
        chatControl.appendChild(img)
    }
}
let draggedEmot = null
chatControl.addEventListener('dragstart', e => {
    const img = e.target.closest?.('img')
    if (img && chatControl.contains(img)) {
        draggedEmot = img
        e.dataTransfer.effectAllowed = 'move'
        e.dataTransfer.setData('text/plain', '')
    }
})
chatControl.addEventListener('dragover', e => {
    if (draggedEmot) {
        e.preventDefault()
        e.dataTransfer.dropEffect = 'move'
    }
})
chatControl.addEventListener('drop', e => {
    if (!draggedEmot) return
    e.preventDefault()
    const dropped = draggedEmot
    draggedEmot = null
    let range = null
    if (document.caretRangeFromPoint) {
        range = document.caretRangeFromPoint(e.clientX, e.clientY)
    } else if (document.caretPositionFromPoint) {
        const p = document.caretPositionFromPoint(e.clientX, e.clientY)
        if (p) { range = document.createRange(); range.setStart(p.offsetNode, p.offset); range.collapse(true) }
    }
    if (range) {
        range.insertNode(dropped)
        range.setStartAfter(dropped)
        range.collapse(true)
        const sel = window.getSelection()
        sel.removeAllRanges()
        sel.addRange(range)
        savedRange = range.cloneRange()
    } else {
        chatControl.appendChild(dropped)
    }
    chatControl.focus()
})
chatControl.addEventListener('dragend', () => { draggedEmot = null })
chatControl.addEventListener('click', e => {
    const img = e.target.closest?.('img')
    if (!img) return
    const sel = window.getSelection()
    if (!sel || !sel.rangeCount || sel.getRangeAt(0).collapsed) return
    const rect = img.getBoundingClientRect()
    const after = (e.clientX - rect.left) > rect.width / 2
    const range = document.createRange()
    after ? range.setStartAfter(img) : range.setStartBefore(img)
    range.collapse(true)
    sel.removeAllRanges()
    sel.addRange(range)
    savedRange = range.cloneRange()
})
function renderAttachments() {
    if (!attachBox) return
    attachBox.textContent = ''
    if (pendingFiles.length === 0) { attachBox.hidden = true; return }
    attachBox.hidden = false
    pendingFiles.forEach((f, i) => {
        const chip = document.createElement('span')
        chip.className = 'att'
        const ic = document.createElement('i'); ic.className = 'ico ico-file'
        const sp = document.createElement('span'); sp.textContent = abbrName(f.name); sp.title = f.name
        const x = document.createElement('a'); x.className = 'ico ico-close'
        x.addEventListener('click', () => { pendingFiles.splice(i, 1); renderAttachments() })
        chip.appendChild(ic); chip.appendChild(sp); chip.appendChild(x)
        attachBox.appendChild(chip)
    })
}

document.addEventListener('click', e => {
    // Dismiss the emot panel when clicking anywhere outside the panel or its toggle button.
    if (emotTip && emotTip.style.display === 'block' && !e.target.closest?.('chat-tip') && !e.target.closest?.('.ico-emot-smile')) {
        emotTip.style.display = 'none'
    }
    const s = e.target.closest?.('img.emot')
    if (s && s.closest('[uigg="emot"]')) {
        const tip = s.closest('chat-tip')
        tip && (tip.style.display = 'none')
        insertEmot(s)
        chatControl.focus()
        return
    }
    if (e.target.matches?.('chat aside img:not(.emot)')) {
        const imgSrc = e.target.getAttribute('src')
        const pop = document.createElement('pop')
        pop.className = 'anime-fade-in center'
        pop.innerHTML = `<img src="${imgSrc}">`
        $('chat')?.appendChild(pop)
    }
    if (e.target.closest('chat pop')) { e.target.closest('chat pop').remove() }
})
$$('chat-list li').forEach(li => {
    li.addEventListener('click', () => {
        chatCont && (chatCont.style.display = 'flex')
        chatNew()
    })
})

// Unload ping via sendBeacon (fallback: keepalive fetch) so the room is reclaimed.
function beaconLeave() {
    if (!room || !cid || dead) return
    // Solo room: skipping leave lets the 180s heartbeat timeout + sweep reclaim
    // the room, so a mere refresh keeps our own history instead of nuking it.
    if (online <= 1) return
    const body = JSON.stringify({ a: 'leave', room, cid })
    const url = location.pathname
    if (navigator.sendBeacon && navigator.sendBeacon(url, new Blob([body], { type: 'application/json' }))) return
    try { fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body, keepalive: true }) } catch {}
}
window.addEventListener('pagehide', beaconLeave)
window.addEventListener('beforeunload', beaconLeave)

}

whenUigg(init)
