// Supabase Edge Function « leo-tv » — v7 (v7 : vérifie que l'appli YouTube de la télé est bien ouverte avant de dire « c'est fait » ; v6 : « passe la pub » = skipAd ; v5 : volume YouTube connu (70 au départ) + pas de 15 ; v4 : titres courts de toute la file → Léo annonce la musique suivante ; v3 : volume de plusieurs crans « fois » ; v2 : file de 10 vidéos → « suivante / précédente » marchent) (Léo met YouTube sur les télés Samsung de la maison)
//
// Ce que fait cette fonction (tout passe ici, AUCUNE clé dans la page) :
//   - relier une télé : on lui donne le « code TV » affiché par l'appli YouTube de la télé
//     (YouTube > Réglages > Associer avec un code TV) + un nom (« salon ») → la télé est rangée pour la famille ;
//   - chercher une vidéo YouTube (recherche officielle, filtre enfants strict) et la lancer sur une télé ;
//   - pause / reprendre / suivante / stop / volume ;
//   - SmartThings (officiel Samsung, facultatif) : allumer la télé et ouvrir YouTube avant de lancer la vidéo.
//     Autorisation une seule fois (OAuth) ; le jeton se renouvelle tout seul.
//
// Sécurité : chaque requête doit venir d'un iPad RELIÉ à la famille (jeton d'appareil de la mémoire, haché en base).
// Rien de la conversation n'est stocké ici. Les codes / jetons des télés restent côté serveur.
//
// Secrets Supabase :
//   YOUTUBE_API_KEY        clé « YouTube Data API v3 » (Google Cloud, gratuite)            — OBLIGATOIRE pour chercher
//   ST_CLIENT_ID / ST_CLIENT_SECRET   appli OAuth SmartThings (créée avec Anthony)          — facultatif (allumer la télé)
//   MAIL_SECRET            déjà présent (sert à signer l'aller-retour SmartThings) — NE PAS MODIFIER
//   SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY   fournis par Supabase
//
// Tables : voir leo_tv_SQL_v1.sql (leo_tv_screens, leo_tv_oauth).
// NB : le pilotage de l'appli YouTube de la télé passe par le protocole « Lounge » de YouTube (non officiel,
// utilisé par les télécommandes YouTube). S'il change un jour, Léo le dira et on adaptera.

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
}
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...corsHeaders, 'Content-Type': 'application/json' } })
class Http extends Error { constructor(public status: number, msg: string) { super(msg) } }
const env = (k: string) => (Deno.env.get(k) || '').trim()
const enc = new TextEncoder()
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('')
const sha = async (t: string) => hex(await crypto.subtle.digest('SHA-256', enc.encode(t)))
const now = () => new Date().toISOString()
const texte = (v: unknown, n: number) => String(v ?? '').replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, n)

// ---------- signature (même secret que les autres fonctions de Léo) ----------
let cleCache: CryptoKey | null = null
async function signer(t: string) {
  if (!cleCache) {
    const secret = env('MAIL_SECRET') || env('BREVO_API_KEY')
    if (secret.length < 12) throw new Error('secret MAIL_SECRET manquant')
    cleCache = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  }
  return hex(await crypto.subtle.sign('HMAC', cleCache, enc.encode(t)))
}

// ---------- base ----------
function base() {
  const url = env('SUPABASE_URL'), cle = env('SUPABASE_SERVICE_ROLE_KEY') || env('SUPABASE_SECRET_KEY')
  if (!url || !cle) throw new Error('accès à la base indisponible')
  const h: Record<string, string> = { apikey: cle, 'Content-Type': 'application/json' }
  if (!cle.startsWith('sb_')) h.Authorization = `Bearer ${cle}`
  return { url, h }
}
async function rest(path: string, init: RequestInit = {}, prefer = '') {
  const b = base()
  const r = await fetch(`${b.url}/rest/v1/${path}`, { ...init, headers: { ...b.h, ...(prefer ? { Prefer: prefer } : {}) } })
  const t = await r.text()
  if (!r.ok) throw new Error('base : ' + t.slice(0, 200))
  return t ? JSON.parse(t) : null
}
const inserer = (t: string, rows: unknown) => rest(t, { method: 'POST', body: JSON.stringify(rows) }, 'return=representation')
const modifier = (t: string, f: string, d: unknown) => rest(`${t}?${f}`, { method: 'PATCH', body: JSON.stringify(d) }, 'return=representation')
const supprimer = (t: string, f: string) => rest(`${t}?${f}`, { method: 'DELETE' }, 'return=representation')
const upsert = (t: string, rows: unknown) => rest(t, { method: 'POST', body: JSON.stringify(rows) }, 'resolution=merge-duplicates,return=representation')

const coups = new Map<string, number[]>()
function limite(cle: string, n: number, ms: number) {
  const t = Date.now(), l = (coups.get(cle) || []).filter(x => t - x < ms)
  if (l.length >= n) return false
  l.push(t); coups.set(cle, l); return true
}

// ---------- appareil relié (même jeton que la mémoire) ----------
async function famille(b: Record<string, any>) {
  const tok = String(b.token || '')
  if (!/^[A-Za-z0-9_-]{40,64}$/.test(tok)) throw new Http(401, 'iPad non relié : active la mémoire dans l’Espace parent')
  const d = (await rest(`leo_devices?token_hash=eq.${await sha('dev|' + tok)}&revoked_at=is.null&select=id,family,expires_at`))[0]
  if (!d || Date.parse(d.expires_at) < Date.now()) throw new Http(401, 'iPad non relié ou expiré : réactive la mémoire dans l’Espace parent')
  if (!limite('f|' + d.family, 40, 60_000)) throw new Http(429, 'trop de demandes, attends un peu')
  return d.family as string
}

// ---------- YouTube : recherche officielle ----------
// titre court et parlable : « JUL - Cœur blanc (Clip Officiel) » → « Cœur blanc »
function court(t: string, chaine = '') {
  let s = String(t || '').replace(/&#39;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, '&')
  s = s.replace(/[(\[【][^)\]】]*[)\]】]/g, ' ').replace(/\b(clip|video|vidéo|audio|lyrics?|paroles|officiel(le)?|official|hd|4k)\b/gi, ' ')
  s = s.replace(/(\s\/\/|[|#]).*$/, '').replace(/\s+/g, ' ').trim()
  const parts = s.split(/\s[-–—:]\s/)
  if (parts.length >= 2) {   // « Artiste - Titre » → Titre
    const n = (x: string) => x.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/officiel|official|vevo|topic|tv|music|[^a-z0-9]/g, '')
    const ch = n(String(chaine || '')).slice(0, 6)
    const i = ch.length >= 3 ? parts.findIndex((p) => n(p).includes(ch)) : -1
    s = (i === 0 ? parts.slice(1).join(' ') : i > 0 ? parts.slice(0, i).join(' ') : parts[0]) || s
  }
  s = s.replace(/\b(ft|feat)\.?\s.*$/i, '').replace(/[\s\-–—:,]+$/g, '').trim()
  const w = s.split(' ')
  if (s.length > 35) { let o = ''; for (const x of w) { if ((o + ' ' + x).trim().length > 32) break; o = (o + ' ' + x).trim() } s = o || s.slice(0, 32) }
  return s
}

async function chercher(q: string, enfant: boolean) {
  const key = env('YOUTUBE_API_KEY')
  if (!key) throw new Http(500, 'la recherche YouTube n’est pas encore branchée (secret YOUTUBE_API_KEY)')
  const p = new URLSearchParams({ part: 'snippet', type: 'video', maxResults: '10', q, key, regionCode: 'FR', relevanceLanguage: 'fr', safeSearch: enfant ? 'strict' : 'moderate', videoEmbeddable: 'any' })
  const r = await fetch('https://www.googleapis.com/youtube/v3/search?' + p)
  if (!r.ok) throw new Http(502, 'recherche YouTube impossible (' + r.status + ')')
  const d = await r.json()
  const it = (d.items || []).filter((x: any) => x.id && x.id.videoId && x.snippet && x.snippet.liveBroadcastContent !== 'live')
  if (!it.length) throw new Http(404, 'aucune vidéo trouvée pour « ' + q + ' »')
  const x = it.slice(0, 10)[0]
  const file = it.slice(0, 10).map((y: any) => court(y.snippet.title, y.snippet.channelTitle))
  return { videoId: x.id.videoId as string, ids: it.map((y: any) => y.id.videoId as string).slice(0, 10).join(','), file, titre: texte(x.snippet.title, 120).replace(/&#39;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, '&'), chaine: texte(x.snippet.channelTitle, 60) }
}

// ---------- YouTube « Lounge » (télécommande de l'appli YouTube de la télé) ----------
const LOUNGE = 'https://www.youtube.com/api/lounge'
async function form(url: string, data: Record<string, string>) {
  const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': 'Mozilla/5.0 (Leo)' }, body: new URLSearchParams(data).toString() })
  return { ok: r.ok, status: r.status, text: await r.text() }
}
async function associer(code: string) {
  const r = await form(`${LOUNGE}/pairing/get_screen`, { pairing_code: code })
  if (!r.ok) throw new Http(400, 'code TV refusé : vérifie le code affiché par YouTube sur la télé (il change à chaque fois)')
  const s = JSON.parse(r.text).screen
  if (!s || !s.screenId || !s.loungeToken) throw new Http(400, 'code TV inconnu')
  return { screenId: s.screenId as string, token: s.loungeToken as string, exp: Number(s.expiration) || Date.now() + 7 * 864e5, nomTV: texte(s.name, 60) }
}
async function jeton(tv: any) {
  if (tv.lounge_token && Date.parse(tv.token_expires) > Date.now() + 3600_000) return tv.lounge_token as string
  const r = await form(`${LOUNGE}/pairing/get_lounge_token_batch`, { screen_ids: tv.screen_id })
  const s = r.ok ? (JSON.parse(r.text).screens || [])[0] : null
  if (!s || !s.loungeToken) throw new Http(410, `je n'arrive plus à joindre la télé « ${tv.nom} » : redonne-moi son code TV dans l'Espace parent`)
  await modifier('leo_tv_screens', `id=eq.${tv.id}`, { lounge_token: s.loungeToken, token_expires: new Date(Number(s.expiration) || Date.now() + 7 * 864e5).toISOString() })
  return s.loungeToken as string
}
async function telecommande(tv: any, cmd: string, args: Record<string, string> = {}) {
  const tok = await jeton(tv)
  const id = crypto.randomUUID()
  const q = (extra: Record<string, string>) => `${LOUNGE}/bc/bind?` + new URLSearchParams({ device: 'REMOTE_CONTROL', id, name: 'Léo', app: 'youtube-desktop', 'mdx-version': '3', loungeIdToken: tok, VER: '8', v: '2', CVER: '1', zx: Math.random().toString(36).slice(2, 14), ...extra })
  const c = await form(q({ RID: '1', t: '1' }), { count: '0' })
  if (!c.ok) {
    if (c.status === 401 || c.status === 410) { await modifier('leo_tv_screens', `id=eq.${tv.id}`, { token_expires: new Date(0).toISOString() }).catch(() => {}) }
    throw new Http(502, `la télé « ${tv.nom} » ne répond pas : est-elle allumée, avec YouTube ouvert ?`)
  }
  // v7 : si la télé n'a pas l'appli YouTube ouverte (ou est en veille), elle n'apparaît pas dans le salon virtuel
  if (c.text.includes('loungeStatus') && !c.text.includes('LOUNGE_SCREEN')) throw new Http(409, `la télé « ${tv.nom} » n'a pas YouTube ouvert (ou elle est éteinte / en veille) : allume-la et ouvre YouTube`)
  const sid = (c.text.match(/\["c","([^"]+)"/) || [])[1], gs = (c.text.match(/\["S","([^"]+)"\]/) || [])[1]
  if (!sid || !gs) throw new Http(502, `la télé « ${tv.nom} » n'a pas accepté la connexion`)
  const data: Record<string, string> = { count: '1', ofs: '0', req0__sc: cmd }
  for (const [k, v] of Object.entries(args)) data['req0_' + k] = v
  const r = await form(q({ SID: sid, gsessionid: gs, RID: '2', AID: '5' }), data)
  if (!r.ok) throw new Http(502, `la télé « ${tv.nom} » a refusé la commande`)
  return true
}

// ---------- SmartThings (facultatif) : allumer + ouvrir YouTube ----------
const ST_API = 'https://api.smartthings.com/v1', ST_AUTH = 'https://api.smartthings.com/oauth/authorize', ST_TOKEN = 'https://auth-global.api.smartthings.com/oauth/token'
const YT_APP = '111299001912'   // identifiant de l'appli YouTube sur les télés Samsung
function stPret() { return !!(env('ST_CLIENT_ID') && env('ST_CLIENT_SECRET')) }
function redirection() { return env('SUPABASE_URL') + '/functions/v1/leo-tv?st=1' }
async function stJeton(family: string) {
  const o = (await rest(`leo_tv_oauth?family=eq.${family}&select=*`))[0]
  if (!o) return null
  if (Date.parse(o.expires_at) > Date.now() + 120_000) return o.access_token as string
  const r = await fetch(ST_TOKEN, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: 'Basic ' + btoa(env('ST_CLIENT_ID') + ':' + env('ST_CLIENT_SECRET')) }, body: new URLSearchParams({ grant_type: 'refresh_token', client_id: env('ST_CLIENT_ID'), refresh_token: o.refresh_token }).toString() })
  if (!r.ok) return null
  const d = await r.json()
  await modifier('leo_tv_oauth', `family=eq.${family}`, { access_token: d.access_token, refresh_token: d.refresh_token || o.refresh_token, expires_at: new Date(Date.now() + (Number(d.expires_in) || 86400) * 1000).toISOString() })
  return d.access_token as string
}
async function stCmd(tok: string, device: string, commands: unknown[]) {
  const r = await fetch(`${ST_API}/devices/${device}/commands`, { method: 'POST', headers: { Authorization: 'Bearer ' + tok, 'Content-Type': 'application/json' }, body: JSON.stringify({ commands }) })
  return r.ok
}
async function stTeles(tok: string) {
  const r = await fetch(`${ST_API}/devices`, { headers: { Authorization: 'Bearer ' + tok } })
  if (!r.ok) return []
  const d = await r.json()
  return (d.items || []).filter((x: any) => /tv/i.test(String(x.ocfDeviceType || '') + ' ' + JSON.stringify(x.components || []).slice(0, 2000)) || /tv|télé|tele/i.test(String(x.label || x.name || '')))
    .map((x: any) => ({ id: x.deviceId, nom: texte(x.label || x.name, 60) }))
}
async function preparerTele(family: string, tv: any) {   // allume + ouvre YouTube si SmartThings est branché
  if (!stPret() || !tv.st_device_id) return false
  const tok = await stJeton(family); if (!tok) return false
  await stCmd(tok, tv.st_device_id, [{ component: 'main', capability: 'switch', command: 'on' }]).catch(() => false)
  await stCmd(tok, tv.st_device_id, [{ component: 'main', capability: 'custom.launchapp', command: 'launchApp', arguments: [YT_APP] }]).catch(() => false)
  return true
}

// ---------- actions ----------
async function teleParNom(family: string, nom: string) {
  const l = await rest(`leo_tv_screens?family=eq.${family}&select=*&order=created_at`)
  if (!l.length) throw new Http(404, 'aucune télé reliée : relie une télé dans l’Espace parent (📺 Télés)')
  const n = (s: string) => s.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '')
  const w = n(nom || '')
  return (w && l.find((t: any) => n(t.nom) === w || w.includes(n(t.nom)) || n(t.nom).includes(w))) || l.find((t: any) => t.par_defaut) || l[0]
}
async function commande(family: string, b: Record<string, any>) {
  const tv = await teleParNom(family, texte(b.tele, 40))
  const a = String(b.what || '')
  if (a === 'mettre') {
    const q = texte(b.recherche, 120); if (!q) throw new Http(400, 'que faut-il mettre ?')
    const v = await chercher(q, b.enfant !== false)
    const prep = await preparerTele(family, tv)
    if (prep) await new Promise((r) => setTimeout(r, 7000))   // le temps que la télé s'allume et que YouTube s'ouvre
    let essai = 0
    for (;;) {
      try { await telecommande(tv, 'setPlaylist', { videoId: v.videoId, videoIds: v.ids, currentTime: '0', currentIndex: '0', listId: '', audioOnly: 'false', params: '', playerParams: '' }); break }
      catch (e) { if (prep && essai++ < 2) { await new Promise((r) => setTimeout(r, 3000)); continue } throw e }
    }
    // v5 : on part d'un volume YouTube CONNU (70) → ensuite chaque cran (15) s'entend vraiment
    await new Promise((r) => setTimeout(r, 1500))
    await telecommande(tv, 'setVolume', { volume: '70' }).catch(() => {})
    await modifier('leo_tv_screens', `id=eq.${tv.id}`, { volume: 70 }).catch(() => {})
    return { ok: true, tele: tv.nom, titre: v.titre, titre_court: v.file[0], file: v.file, chaine: v.chaine }
  }
  const map: Record<string, [string, Record<string, string>?]> = { pause: ['pause'], reprendre: ['play'], suivante: ['next'], precedente: ['previous'], stop: ['stopVideo'], pub: ['skipAd'] }
  if (a === 'volume_plus' || a === 'volume_moins') {
    const n = Math.max(1, Math.min(10, Math.round(Number(b.fois) || 1)))
    const vol = Math.max(0, Math.min(100, (Number(tv.volume) || 70) + (a === 'volume_plus' ? 15 : -15) * n))
    if (stPret() && tv.st_device_id) { const tok = await stJeton(family); if (tok) { let ok = true; for (let i = 0; i < n && ok; i++) ok = await stCmd(tok, tv.st_device_id, [{ component: 'main', capability: 'audioVolume', command: a === 'volume_plus' ? 'volumeUp' : 'volumeDown' }]); if (ok) return { ok: true, tele: tv.nom, crans: n } } }
    await telecommande(tv, 'setVolume', { volume: String(vol) })
    await modifier('leo_tv_screens', `id=eq.${tv.id}`, { volume: vol })
    return { ok: true, tele: tv.nom, volume: vol, crans: n }
  }
  if (a === 'eteindre') {
    if (!(stPret() && tv.st_device_id)) throw new Http(400, 'pour éteindre la télé, il faut brancher SmartThings')
    const tok = await stJeton(family); if (!tok || !await stCmd(tok, tv.st_device_id, [{ component: 'main', capability: 'switch', command: 'off' }])) throw new Http(502, 'je n’ai pas pu éteindre la télé')
    return { ok: true, tele: tv.nom }
  }
  const m = map[a]; if (!m) throw new Http(400, 'commande inconnue')
  await telecommande(tv, m[0], m[1] || {})
  return { ok: true, tele: tv.nom }
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders })
  try {
    // retour de l'autorisation SmartThings (navigateur)
    if (req.method === 'GET') {
      const u = new URL(req.url)
      if (u.searchParams.get('st') !== '1') return json({ error: 'Méthode non autorisée' }, 405)
      const [fam, sig] = String(u.searchParams.get('state') || '').split('.')
      const code = u.searchParams.get('code') || ''
      const page = (msg: string) => new Response(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><body style="font:20px system-ui;padding:30px;background:#0b1020;color:#fff">${msg}</body>`, { headers: { 'Content-Type': 'text/html; charset=utf-8' } })
      if (!fam || !sig || sig !== await signer('st|' + fam) || !code) return page('❌ Autorisation refusée ou expirée. Recommence depuis Léo.')
      const r = await fetch(ST_TOKEN, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: 'Basic ' + btoa(env('ST_CLIENT_ID') + ':' + env('ST_CLIENT_SECRET')) }, body: new URLSearchParams({ grant_type: 'authorization_code', client_id: env('ST_CLIENT_ID'), code, redirect_uri: redirection() }).toString() })
      if (!r.ok) return page('❌ SmartThings a refusé : ' + texte(await r.text(), 150))
      const d = await r.json()
      await upsert('leo_tv_oauth', { family: fam, access_token: d.access_token, refresh_token: d.refresh_token, expires_at: new Date(Date.now() + (Number(d.expires_in) || 86400) * 1000).toISOString(), updated_at: now() })
      return page('✅ SmartThings est relié à Léo. Tu peux fermer cette page et revenir dans Léo.')
    }
    if (req.method !== 'POST') return json({ error: 'Méthode non autorisée' }, 405)
    const brut = await req.text()
    if (brut.length > 8000) return json({ error: 'requête trop lourde' }, 413)
    const b = JSON.parse(brut || '{}')
    const F = await famille(b)
    switch (b.action) {
      case 'list': {
        const l = await rest(`leo_tv_screens?family=eq.${F}&select=id,nom,par_defaut,st_device_id,created_at&order=created_at`)
        const st = stPret() ? !!(await rest(`leo_tv_oauth?family=eq.${F}&select=family`))[0] : false
        return json({ ok: true, teles: l, smartthings: { dispo: stPret(), relie: st } })
      }
      case 'pair': {
        const nom = texte(b.nom, 30), code = String(b.code || '').replace(/\D/g, '')
        if (!nom) throw new Http(400, 'donne un nom à la télé (ex. salon)')
        if (code.length < 8 || code.length > 16) throw new Http(400, 'le code TV fait 12 chiffres')
        if (!limite('p|' + F, 8, 600_000)) throw new Http(429, 'trop d’essais, attends quelques minutes')
        const s = await associer(code)
        const deja = (await rest(`leo_tv_screens?family=eq.${F}&screen_id=eq.${encodeURIComponent(s.screenId)}&select=id`))[0]
        const row = { family: F, nom, screen_id: s.screenId, lounge_token: s.token, token_expires: new Date(s.exp).toISOString() }
        if (deja) await modifier('leo_tv_screens', `id=eq.${deja.id}`, row)
        else { const n = (await rest(`leo_tv_screens?family=eq.${F}&select=id`)).length; await inserer('leo_tv_screens', { ...row, par_defaut: n === 0 }) }
        return json({ ok: true, nom, nomTV: s.nomTV })
      }
      case 'delete': { await supprimer('leo_tv_screens', `family=eq.${F}&id=eq.${String(b.id || '').replace(/[^0-9a-f-]/g, '')}`); return json({ ok: true }) }
      case 'default': {
        const id = String(b.id || '').replace(/[^0-9a-f-]/g, '')
        await modifier('leo_tv_screens', `family=eq.${F}`, { par_defaut: false }); await modifier('leo_tv_screens', `family=eq.${F}&id=eq.${id}`, { par_defaut: true })
        return json({ ok: true })
      }
      case 'st_url': {
        if (!stPret()) throw new Http(400, 'SmartThings n’est pas encore configuré (secrets ST_CLIENT_ID / ST_CLIENT_SECRET)')
        const state = F + '.' + await signer('st|' + F)
        const u = ST_AUTH + '?' + new URLSearchParams({ client_id: env('ST_CLIENT_ID'), response_type: 'code', redirect_uri: redirection(), scope: 'r:devices:* x:devices:*', state })
        return json({ ok: true, url: u })
      }
      case 'st_devices': {
        const tok = await stJeton(F); if (!tok) throw new Http(400, 'SmartThings pas encore relié')
        return json({ ok: true, appareils: await stTeles(tok) })
      }
      case 'st_link': {   // associe une télé SmartThings à une télé YouTube (même pièce)
        const id = String(b.id || '').replace(/[^0-9a-f-]/g, ''), dev = String(b.device || '').replace(/[^0-9a-f-]/g, '')
        await modifier('leo_tv_screens', `family=eq.${F}&id=eq.${id}`, { st_device_id: dev || null })
        return json({ ok: true })
      }
      case 'command': return json(await commande(F, b))
      default: return json({ error: 'action inconnue' }, 400)
    }
  } catch (e) {
    if (e instanceof Http) return json({ error: e.message }, e.status)
    return json({ error: e instanceof Error ? e.message : String(e) }, 500)
  }
})
