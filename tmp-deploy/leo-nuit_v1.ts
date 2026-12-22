// Supabase Edge Function « leo-nuit » — v1 : RANGEMENT DE LA MÉMOIRE DE LÉO, chaque nuit.
// Règles de sécurité (voulues par Anthony : « rien d'important ne doit être effacé, aucune erreur ») :
//   - JAMAIS de suppression : un souvenir rangé passe seulement au statut « obsolete » (grisé, toujours visible) ;
//   - chaque nuit est notée dans leo_memory_nights et peut être ANNULÉE en un clic (tout revient comme avant) ;
//   - les souvenirs écrits par le parent (source « parent ») ne sont touchés QUE s'ils existent en double mot pour mot ;
//   - fusions par l'IA : seulement si les souvenirs disent EXACTEMENT la même chose, même personne, 8 fusions max par nuit.
// Déclenchement : chaque nuit par pg_cron (en-tête x-nuit-key = secret NUIT_KEY), ou depuis l'Espace parent (jeton d'appareil).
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


const enc2 = new TextEncoder()
function egal(a: string, b: string) { const x = enc2.encode(a), y = enc2.encode(b); if (x.length !== y.length) return false; let d = 0; for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i]; return d === 0 }
const norm = (t: string) => String(t || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9]+/g, ' ').trim()
const parisJour = () => new Intl.DateTimeFormat('en-CA', { timeZone: 'Europe/Paris', year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date())

async function embed(textes: string[]): Promise<number[][]> {
  const r = await fetch('https://api.openai.com/v1/embeddings', { method: 'POST', headers: { Authorization: `Bearer ${env('OPENAI_API_KEY')}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ model: env('MEMORY_EMBED_MODEL') || 'text-embedding-3-small', input: textes.map((t) => t.slice(0, 2000)) }) })
  if (!r.ok) throw new Error('embeddings : ' + (await r.text()).slice(0, 150))
  return (await r.json()).data.map((x: any) => x.embedding)
}
const vec = (e: number[]) => '[' + e.map((x) => +x.toFixed(6)).join(',') + ']'
async function marquer(ids: string[], statut: string) {
  if (!ids.length) return
  await rest(`leo_memories?id=in.(${ids.join(',')})`, { method: 'PATCH', body: JSON.stringify({ status: statut, updated_at: new Date().toISOString() }) }, 'return=minimal')
}

// ---------- l'IA repère les souvenirs qui disent EXACTEMENT la même chose ----------
async function fusionsIA(liste: any[]) {
  if (liste.length < 2 || !env('OPENAI_API_KEY')) return []
  const lignes = liste.map((m, i) => `${i}. ${m.content}`).join('\n')
  const consigne = `Voici des souvenirs courts sur UNE même personne (ou sur Léo, ou la famille). Trouve seulement les groupes qui disent EXACTEMENT LA MÊME CHOSE avec d'autres mots (vrais doublons). Ne regroupe JAMAIS deux souvenirs qui apportent chacun une information différente (ex. « aime Fortnite » et « joue à Fortnite le soir » sont DIFFÉRENTS ; « aime Fortnite » et « adore jouer à Fortnite » sont des doublons). Dans le doute, ne regroupe pas. Pour chaque groupe, écris une seule phrase qui garde TOUTES les informations du groupe, sans rien inventer, 25 mots max. Réponds UNIQUEMENT en JSON : {"groupes":[{"numeros":[0,3],"texte":"…"}]} (liste vide s'il n'y a aucun vrai doublon).`
  for (const model of [env('MEMORY_MODEL') || 'gpt-4.1-mini', 'gpt-4.1-mini']) {
    const r = await fetch('https://api.openai.com/v1/chat/completions', { method: 'POST', headers: { Authorization: `Bearer ${env('OPENAI_API_KEY')}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ model, temperature: 0, response_format: { type: 'json_object' }, messages: [{ role: 'system', content: consigne }, { role: 'user', content: lignes }] }) })
    if (!r.ok) continue
    try { const d = await r.json(); const g = JSON.parse(d.choices[0].message.content).groupes || []; return g } catch { return [] }
  }
  return []
}

// ---------- une nuit de rangement pour UNE famille ----------
async function ranger(F: string) {
  const actions: any[] = [], now = Date.now(), jour = parisJour()
  const mems = await rest(`leo_memories?family=eq.${F}&status=neq.obsolete&select=id,person_id,visibility,kind,durability,status,importance,content,source,event_date,expires_at,created_at&order=created_at`)
  const vus = new Set<string>()
  // 1) doublons MOT POUR MOT (toutes sources) : on garde le plus ancien
  const groupes = new Map<string, any[]>()
  for (const m of mems) { const k = m.visibility + '|' + (m.person_id || '') + '|' + norm(m.content); if (!groupes.has(k)) groupes.set(k, []); groupes.get(k)!.push(m) }
  for (const g of groupes.values()) {
    if (g.length < 2) continue
    const [garde, ...autres] = g
    await marquer(autres.map((x) => x.id), 'obsolete')
    autres.forEach((x) => vus.add(x.id))
    actions.push({ type: 'doublon', keep: garde.id, ids: autres.map((x) => x.id), avant: autres.map((x) => x.status), texte: garde.content })
  }
  // 2) souvenirs TEMPORAIRES dépassés (jamais ceux du parent)
  for (const m of mems) {
    if (vus.has(m.id) || m.source === 'parent' || m.durability !== 'temporaire') continue
    const fini = (m.expires_at && Date.parse(m.expires_at) < now) || (m.event_date && m.event_date < jour)
    if (!fini) continue
    await marquer([m.id], 'obsolete'); vus.add(m.id)
    actions.push({ type: 'depasse', ids: [m.id], avant: [m.status], texte: m.content, raison: 'date passée (' + (m.event_date || String(m.expires_at).slice(0, 10)) + ')' })
  }
  // 3) vrais doublons avec d'autres mots (IA), seulement parmi les souvenirs RACONTÉS (jamais ceux du parent), 8 fusions max
  let n = 0
  const parQui = new Map<string, any[]>()
  for (const m of mems) { if (vus.has(m.id) || m.source === 'parent') continue; const k = m.visibility + '|' + (m.person_id || ''); if (!parQui.has(k)) parQui.set(k, []); parQui.get(k)!.push(m) }
  for (const liste of parQui.values()) {
    if (n >= 8 || liste.length < 2) continue
    const lot = liste.slice(-60)
    const gs = await fusionsIA(lot)
    for (const g of gs) {
      if (n >= 8) break
      const idx = [...new Set((g.numeros || []).map(Number))].filter((i: any) => Number.isInteger(i) && i >= 0 && i < lot.length) as number[]
      const txt = texte(g.texte, 280)
      if (idx.length < 2 || txt.length < 3) continue
      const src = idx.map((i) => lot[i]).filter((x) => !vus.has(x.id)); if (src.length < 2) continue
      const base = src[0]
      const rang = { confirme: 3, declare: 2, a_confirmer: 1, contradictoire: 0 } as Record<string, number>
      const statut = src.map((x) => x.status).sort((a, b) => (rang[b] || 0) - (rang[a] || 0))[0]
      const [e] = await embed([txt])
      const [nouveau] = await rest('leo_memories', { method: 'POST', body: JSON.stringify({ family: F, person_id: base.person_id, visibility: base.visibility, kind: base.kind, durability: base.durability, status: statut, reliability: 0.8, importance: Math.max(...src.map((x) => x.importance || 3)), content: txt, source: base.source === 'leo' ? 'leo' : 'conversation', source_ref: 'nuit', embedding: vec(e) }) }, 'return=representation')
      await marquer(src.map((x) => x.id), 'obsolete'); src.forEach((x) => vus.add(x.id))
      actions.push({ type: 'fusion', ids: src.map((x) => x.id), avant: src.map((x) => x.status), nouveau_id: nouveau.id, texte: txt, anciens: src.map((x) => x.content) })
      n++
    }
  }
  const c = (t: string) => actions.filter((a) => a.type === t).reduce((s, a) => s + a.ids.length, 0)
  const resume = actions.length ? `${c('doublon')} doublon(s) rangé(s), ${c('depasse')} souvenir(s) dépassé(s), ${actions.filter((a) => a.type === 'fusion').length} fusion(s)` : 'rien à ranger'
  const [nuit] = await rest('leo_memory_nights', { method: 'POST', body: JSON.stringify({ family: F, actions, resume }) }, 'return=representation')
  return { ok: true, id: nuit.id, resume, actions: actions.length }
}
async function annuler(F: string, id: string) {
  if (!/^[0-9a-f-]{36}$/.test(id)) throw new Http(400, 'nuit inconnue')
  const [n] = await rest(`leo_memory_nights?family=eq.${F}&id=eq.${id}&select=*`)
  if (!n) throw new Http(404, 'nuit inconnue'); if (n.undone_at) return { ok: true, deja: true }
  for (const a of [...(n.actions || [])].reverse()) {
    for (let i = 0; i < a.ids.length; i++) await rest(`leo_memories?family=eq.${F}&id=eq.${a.ids[i]}`, { method: 'PATCH', body: JSON.stringify({ status: a.avant[i] || 'declare', updated_at: new Date().toISOString() }) }, 'return=minimal')
    if (a.nouveau_id) await marquer([a.nouveau_id], 'obsolete')
  }
  await rest(`leo_memory_nights?id=eq.${id}`, { method: 'PATCH', body: JSON.stringify({ undone_at: new Date().toISOString() }) }, 'return=minimal')
  return { ok: true }
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders })
  try {
    if (req.method !== 'POST') return json({ error: 'Méthode non autorisée' }, 405)
    const k = env('NUIT_KEY'), cle = req.headers.get('x-nuit-key') || ''
    if (cle) {   // tâche de nuit (pg_cron) : toutes les familles dont la mémoire est active
      if (k.length < 20 || !egal(k, cle)) return json({ error: 'non autorisé' }, 403)
      const fams = await rest('leo_family_auth?memory_enabled=eq.true&select=family')
      const res: any[] = []
      for (const f of fams) { try { res.push(await ranger(f.family)) } catch (e) { res.push({ error: String(e).slice(0, 120) }) } }
      return json({ ok: true, familles: res.length, res })
    }
    const brut = await req.text(); if (brut.length > 2000) return json({ error: 'requête trop lourde' }, 413)
    const b = JSON.parse(brut || '{}')
    const F = await famille(b)
    if (b.action === 'journal') return json({ ok: true, nuits: await rest(`leo_memory_nights?family=eq.${F}&select=id,ran_at,resume,actions,undone_at&order=ran_at.desc&limit=7`) })
    if (b.action === 'lancer') return json(await ranger(F))
    if (b.action === 'annuler') return json(await annuler(F, String(b.id || '')))
    throw new Http(400, 'action inconnue')
  } catch (e) {
    const st = e instanceof Http ? e.status : 500
    return json({ error: e instanceof Error ? e.message : String(e) }, st)
  }
})
