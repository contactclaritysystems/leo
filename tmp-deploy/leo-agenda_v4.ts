// Supabase Edge Function « leo-agenda » — v4 (v4 : modifier un rendez-vous ; v3 : jour et heure séparés pour le calendrier ; v2 : liste jusqu'à un an) — v1 : l'agenda familial de Léo (rendez-vous, activités, anniversaires, rappels).
// Heures en heure de Paris. Récurrences : quotidien, hebdo, mensuel, annuel.
// Sécurité : chaque requête vient d'un iPad relié à la famille (jeton d'appareil de la mémoire, haché en base).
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



const inserer = (t: string, rows: unknown) => rest(t, { method: 'POST', body: JSON.stringify(rows) }, 'return=representation')
const modifier = (t: string, f: string, d: unknown) => rest(`${t}?${f}`, { method: 'PATCH', body: JSON.stringify(d) }, 'return=representation')
const supprimer = (t: string, f: string) => rest(`${t}?${f}`, { method: 'DELETE' }, 'return=representation')

// ---------- heure de Paris ----------
const TZ = 'Europe/Paris'
function paris(d: Date) {   // composantes locales de Paris
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-GB', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(d).map((x) => [x.type, x.value]))
  return { y: +p.year, m: +p.month, d: +p.day, h: +p.hour, mi: +p.minute }
}
function deParis(y: number, m: number, d: number, h = 0, mi = 0) {   // heure de Paris → Date (UTC)
  let t = Date.UTC(y, m - 1, d, h, mi)
  for (let k = 0; k < 2; k++) { const p = paris(new Date(t)); t -= (Date.UTC(p.y, p.m - 1, p.d, p.h, p.mi) - Date.UTC(y, m - 1, d, h, mi)) }
  return new Date(t)
}
const JOURS = ['dimanche', 'lundi', 'mardi', 'mercredi', 'jeudi', 'vendredi', 'samedi']
const MOIS = ['janvier', 'février', 'mars', 'avril', 'mai', 'juin', 'juillet', 'août', 'septembre', 'octobre', 'novembre', 'décembre']
function dire(d: Date, journee: boolean) {
  const p = paris(d), j = JOURS[new Date(Date.UTC(p.y, p.m - 1, p.d)).getUTCDay()]
  return `${j} ${p.d === 1 ? '1er' : p.d} ${MOIS[p.m - 1]}` + (journee ? '' : ` à ${p.h}h${p.mi ? String(p.mi).padStart(2, '0') : ''}`)
}
function suivante(d: Date, rec: string, n: number) {   // n-ième répétition, en gardant l'heure locale
  const p = paris(d)
  if (rec === 'quotidien') return deParis(p.y, p.m, p.d + n, p.h, p.mi)
  if (rec === 'hebdo') return deParis(p.y, p.m, p.d + 7 * n, p.h, p.mi)
  if (rec === 'mensuel') return deParis(p.y, p.m + n, p.d, p.h, p.mi)
  if (rec === 'annuel') return deParis(p.y + n, p.m, p.d, p.h, p.mi)
  return d
}
function occurrences(e: any, de: Date, a: Date) {   // toutes les dates de l'événement entre de et a
  const out: Date[] = [], q = new Date(e.quand)
  if (e.recurrence === 'aucune') { if (q >= de && q <= a) out.push(q); return out }
  const pas = { quotidien: 1, hebdo: 7, mensuel: 28, annuel: 365 }[e.recurrence as string] || 7
  let n = Math.max(0, Math.floor((de.getTime() - q.getTime()) / (pas * 864e5)) - 1)
  for (let k = 0; k < 400; k++, n++) { const o = suivante(q, e.recurrence, n); if (o > a) break; if (o >= de) out.push(o) }
  return out
}

// ---------- actions ----------
const RECS = ['aucune', 'quotidien', 'hebdo', 'mensuel', 'annuel']
async function ajouter(F: string, b: Record<string, any>) {
  const titre = texte(b.titre, 120); if (titre.length < 2) throw new Http(400, 'quoi noter dans l’agenda ?')
  const dm = String(b.date || '').match(/^(\d{4})-(\d{2})-(\d{2})$/); if (!dm) throw new Http(400, 'il me faut la date (AAAA-MM-JJ)')
  const hm = String(b.heure || '').match(/^(\d{1,2})[:hH](\d{2})?$/)
  const journee = !hm
  const quand = deParis(+dm[1], +dm[2], +dm[3], hm ? +hm[1] : 9, hm ? +(hm[2] || 0) : 0)
  const recurrence = RECS.includes(b.recurrence) ? b.recurrence : 'aucune'
  if (recurrence === 'aucune' && quand.getTime() < Date.now() - 864e5) throw new Http(400, 'cette date est déjà passée')
  const rappel = Math.max(0, Math.min(10080, Math.round(Number(b.rappel_minutes ?? b.rappel_min ?? 15)) || 0))
  const n = (await rest(`leo_agenda?family=eq.${F}&select=id`)).length; if (n >= 500) throw new Http(400, 'agenda plein')
  const [r] = await inserer('leo_agenda', { family: F, titre, quand: quand.toISOString(), journee, pour: texte(b.pour, 40) || null, recurrence, rappel_min: rappel })
  return { ok: true, id: r.id, titre, quand: dire(quand, journee), pour: r.pour || 'toute la famille', recurrence }
}
async function lister(F: string, b: Record<string, any>) {
  const jours = Math.max(1, Math.min(366, Number(b.jours) || 7))
  const dm = String(b.date || '').match(/^(\d{4})-(\d{2})-(\d{2})$/)
  const p0 = dm ? { y: +dm[1], m: +dm[2], d: +dm[3] } : paris(new Date())
  const de = deParis(p0.y, p0.m, p0.d, 0, 0), a = deParis(p0.y, p0.m, p0.d + jours, 0, 0)
  const l = await rest(`leo_agenda?family=eq.${F}&select=*&order=quand`)
  const pour = texte(b.pour, 40).toLowerCase()
  const out: any[] = []
  for (const e of l) {
    if (pour && e.pour && e.pour.toLowerCase() !== pour) continue
    for (const o of occurrences(e, de, a)) { const p = paris(o); out.push({ id: e.id, titre: e.titre, quand: dire(o, e.journee), jour: `${p.y}-${String(p.m).padStart(2, '0')}-${String(p.d).padStart(2, '0')}`, heure: e.journee ? '' : `${p.h}h${String(p.mi).padStart(2, '0')}`, t: o.getTime(), pour: e.pour || 'toute la famille', recurrence: e.recurrence }) }
  }
  out.sort((x, y) => x.t - y.t)
  return { ok: true, du: dire(de, true), jours, evenements: out.slice(0, 200).map(({ t, ...x }) => x) }
}
async function enlever(F: string, b: Record<string, any>) {
  if (b.id && /^[0-9a-f-]{36}$/.test(String(b.id))) { const r = await supprimer('leo_agenda', `family=eq.${F}&id=eq.${b.id}`); return { ok: true, supprime: r.length } }
  const t = texte(b.titre, 120).toLowerCase(); if (t.length < 2) throw new Http(400, 'quoi enlever ?')
  const l = await rest(`leo_agenda?family=eq.${F}&select=id,titre,quand,journee&order=quand`)
  const n = (s: string) => s.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '')
  const e = l.find((x: any) => n(x.titre) === n(t)) || l.find((x: any) => n(x.titre).includes(n(t)) || n(t).includes(n(x.titre)))
  if (!e) throw new Http(404, 'je ne trouve pas « ' + t + ' » dans l’agenda')
  await supprimer('leo_agenda', `family=eq.${F}&id=eq.${e.id}`)
  return { ok: true, supprime: 1, titre: e.titre, quand: dire(new Date(e.quand), e.journee) }
}
async function changer(F: string, b: Record<string, any>) {   // v4 : décaler / renommer / changer la personne
  const t = texte(b.titre, 120); if (t.length < 2) throw new Http(400, 'quel rendez-vous modifier ?')
  const n = (x: string) => x.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '')
  const l = await rest(`leo_agenda?family=eq.${F}&select=*&order=quand`)
  let c = l.filter((x: any) => n(x.titre) === n(t)); if (!c.length) c = l.filter((x: any) => n(x.titre).includes(n(t)) || n(t).includes(n(x.titre)))
  if (!c.length) throw new Http(404, 'je ne trouve pas « ' + t + ' » dans l’agenda')
  const ad = String(b.ancienne_date || '').match(/^(\d{4})-(\d{2})-(\d{2})$/)
  if (ad) { const k = ad[0]; const f = c.filter((x: any) => { const p = paris(new Date(x.quand)); return `${p.y}-${String(p.m).padStart(2, '0')}-${String(p.d).padStart(2, '0')}` === k }); if (f.length) c = f }
  const now = Date.now(), e = c.find((x: any) => new Date(x.quand).getTime() >= now - 864e5) || c[0]
  const p = paris(new Date(e.quand)), maj: Record<string, unknown> = { dernier_rappel: null }
  const dm = String(b.date || '').match(/^(\d{4})-(\d{2})-(\d{2})$/), hm = String(b.heure || '').match(/^(\d{1,2})[:hH](\d{2})?$/)
  if (dm || hm) {
    const y = dm ? +dm[1] : p.y, mo = dm ? +dm[2] : p.m, d = dm ? +dm[3] : p.d
    const jr = hm ? false : e.journee
    maj.quand = deParis(y, mo, d, hm ? +hm[1] : p.h, hm ? +(hm[2] || 0) : p.mi).toISOString(); maj.journee = jr
  }
  const nt = texte(b.nouveau_titre, 120); if (nt.length >= 2) maj.titre = nt
  const po = texte(b.pour, 40); if (po) maj.pour = po.toLowerCase() === 'famille' || po.toLowerCase() === 'toute la famille' ? null : po
  if (Number(b.rappel_minutes) > 0) maj.rappel_min = Math.min(10080, Math.round(Number(b.rappel_minutes)))
  const [r] = await modifier('leo_agenda', `family=eq.${F}&id=eq.${e.id}`, maj)
  return { ok: true, avant: dire(new Date(e.quand), e.journee) + ' — ' + e.titre, apres: dire(new Date(r.quand), r.journee) + ' — ' + r.titre, pour: r.pour || 'toute la famille' }
}
async function rappels(F: string) {   // ce qu'il faut rappeler MAINTENANT (fenêtre de 15 min)
  const now = Date.now(), l = await rest(`leo_agenda?family=eq.${F}&select=*`)
  const out: any[] = []
  for (const e of l) {
    for (const o of occurrences(e, new Date(now - 864e5), new Date(now + 8 * 864e5))) {
      const p = paris(o)
      const quandRappel = e.journee ? deParis(p.y, p.m, p.d, 8, 0).getTime() : o.getTime() - e.rappel_min * 60e3
      if (quandRappel > now || now - quandRappel > 15 * 60e3) continue
      if (e.dernier_rappel && new Date(e.dernier_rappel).getTime() >= o.getTime()) continue
      await modifier('leo_agenda', `id=eq.${e.id}`, { dernier_rappel: o.toISOString() })
      out.push({ titre: e.titre, quand: dire(o, e.journee), pour: e.pour || 'toute la famille', dans_minutes: e.journee ? null : Math.max(0, Math.round((o.getTime() - now) / 60e3)) })
    }
  }
  return { ok: true, rappels: out }
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders })
  try {
    if (req.method !== 'POST') return json({ error: 'Méthode non autorisée' }, 405)
    const brut = await req.text()
    if (brut.length > 4000) return json({ error: 'requête trop lourde' }, 413)
    const b = JSON.parse(brut || '{}')
    const F = await famille(b)
    if (b.action === 'ajouter') return json(await ajouter(F, b))
    if (b.action === 'lister') return json(await lister(F, b))
    if (b.action === 'supprimer') return json(await enlever(F, b))
    if (b.action === 'modifier') return json(await changer(F, b))
    if (b.action === 'rappels') return json(await rappels(F))
    throw new Http(400, 'action inconnue')
  } catch (e) {
    const st = e instanceof Http ? e.status : 500
    return json({ error: e instanceof Error ? e.message : String(e) }, st)
  }
})
