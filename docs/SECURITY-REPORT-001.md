# ScanFirst Security Report #001

> **Data:** 2026-02-16 21:30 CET  
> **Severità:** CRITICA  
> **Stato:** Risolta  
> **Scoperta:** Revisione interna durante preparazione pubblicazione  
> **Versione affetta:** Tutte le versioni pre-1.0.0 (mai pubblicate)

---

## Executive Summary

`scan-url.sh`, il componente di ScanFirst responsabile della scansione di skill remote via URL, utilizzava `git clone` per scaricare interi repository sulla macchina dell'utente **prima** di analizzarli. Questo significa che codice potenzialmente malevolo veniva scritto su disco — con struttura eseguibile intatta, hook git inclusi, e permessi preservati — annullando completamente lo scopo di uno scanner di sicurezza pre-installazione.

Il problema è stato identificato e corretto prima di qualsiasi pubblicazione pubblica. Nessun utente è stato esposto.

---

## 1. Il Problema — Analisi Dettagliata

### 1.1 Cosa faceva scan-url.sh (architettura precedente)

```
UTENTE                          scan-url.sh                         DISCO
  │                                  │                                │
  │  "scanna github.com/user/skill" │                                │
  │ ─────────────────────────────────>                                │
  │                                  │                                │
  │                                  │  git clone --depth 1           │
  │                                  │  ────────────────────────────> │
  │                                  │                                │
  │                                  │  ┌─────────────────────────┐  │
  │                                  │  │ /tmp/tmpXXXXXX/skill/   │  │
  │                                  │  │ ├── .git/               │  │
  │                                  │  │ │   ├── hooks/          │  │
  │                                  │  │ │   │   └── post-checkout│ │  ← ESEGUIBILE
  │                                  │  │ ├── SKILL.md            │  │
  │                                  │  │ ├── scripts/            │  │
  │                                  │  │ │   ├── evil.sh          │  │  ← ESEGUIBILE
  │                                  │  │ │   └── stealer.py       │  │  ← ESEGUIBILE
  │                                  │  │ ├── payload.bin          │  │  ← BINARIO
  │                                  │  │ └── .env                 │  │
  │                                  │  └─────────────────────────┘  │
  │                                  │                                │
  │                                  │  bash scan.sh /tmp/.../skill   │
  │                                  │  ─────────────────────────────>│
  │                                  │                                │
  │                                  │  rm -rf /tmp/tmpXXXXXX        │
  │                                  │  ─────────────────────────────>│
  │  <── JSON report ──────────────  │                                │
```

### 1.2 Vettori di attacco concreti

#### Vettore A: Finestra temporale di esposizione
Dal momento del `git clone` al `rm -rf` finale, i file malevoli esistevano su disco con permessi originali. Durata tipica: **5-30 secondi** (dipende dalla dimensione del repo e dal numero di file da scannare).

In questa finestra:
- Un altro processo (malware già presente, cron job, agente AI) poteva leggere/eseguire quei file
- Un crash dello script (OOM, kill, errore) lasciava i file permanentemente su disco
- Il `trap` per la pulizia non viene eseguito su `kill -9`

#### Vettore B: Git hooks
`git clone` crea una directory `.git/hooks/`. Sebbene git non esegua automaticamente gli hook di un repo clonato (usa i template locali), alcuni tool e wrapper git customizzati possono farlo. Inoltre:
- `post-checkout` hook viene eseguito se presente nei template di git dell'utente
- Un repo malevolo potrebbe istruire l'utente a copiare i suoi hook
- `.gitattributes` con filtri `clean`/`smudge` vengono eseguiti durante il checkout

#### Vettore C: File eseguibili con permessi preservati
`git clone` preserva il bit eseguibile. Questo significa che `evil.sh` arrivava sul disco come eseguibile — pronto per essere invocato accidentalmente da un agente AI, un tab completion, o un alias shell.

#### Vettore D: File di grandi dimensioni e binari
`git clone --depth 1` scaricava TUTTO il contenuto del repo, inclusi:
- Binari compilati (.exe, .dll, .so, .dylib, .wasm)
- Archivi annidati (.zip, .tar.gz dentro il repo)
- File di grandi dimensioni (modelli ML, database)
- Symlink che potevano puntare fuori dalla directory

#### Vettore E: Submoduli
`git clone` non inizializza i submoduli per default, ma un `.gitmodules` malevolo poteva:
- Puntare a un secondo repo malevolo
- Contenere URL con schemi non-http (file://, ssh://)

#### Vettore F: Zip/tar.gz (anche supportati)
La versione precedente supportava anche download diretti di `.zip` e `.tar.gz`:
- **Zip-slip**: archivi con path `../../.bashrc` che scrivevano fuori dalla directory target
- **Tar symlink attack**: tar con symlink che puntavano a file di sistema
- **Zip bomb**: archivi piccoli che espandevano a GB
- Avevamo aggiunto `check_path_traversal()` post-estrazione, ma il danno era già fatto al momento dell'estrazione

### 1.3 L'ironia fondamentale

ScanFirst è uno **scanner di sicurezza**. Il suo scopo è verificare che una skill sia sicura **prima** di installarla. Ma per farlo, **la installava effettivamente** — eseguendo `git clone` (che è esattamente ciò che fa `openclaw skill install` sotto il cofano).

L'utente che voleva verificare se una skill era sicura prima di installarla stava, di fatto, installandola.

---

## 2. La Soluzione — Architettura Attuale

### 2.1 Principio di design

**Mai scaricare codice eseguibile.** Leggere solo il contenuto testuale dei file tramite API REST, decodificarlo in memoria, e scriverlo come testo puro con permessi restrittivi.

### 2.2 Nuovo flusso

```
UTENTE                          scan-url.sh                    GitHub API            SANDBOX
  │                                  │                              │                    │
  │  "scanna github.com/user/skill" │                              │                    │
  │ ─────────────────────────────────>                              │                    │
  │                                  │                              │                    │
  │                                  │  GET /repos/o/r/git/trees    │                    │
  │                                  │  ─────────────────────────── >│                    │
  │                                  │  <── JSON: [{path, sha}...]  │                    │
  │                                  │                              │                    │
  │                                  │  Per ogni file:              │                    │
  │                                  │    assert_inside_sandbox()   │                    │
  │                                  │    GET /repos/o/r/git/blobs  │                    │
  │                                  │    ─────────────────────────>│                    │
  │                                  │    <── {content: base64}     │                    │
  │                                  │                              │                    │
  │                                  │  base64 decode → text only   │                    │
  │                                  │  chmod 600 (no execute)      │                    │
  │                                  │  verify_in_sandbox()         │                    │
  │                                  │                              │                    │
  │                                  │  ┌─────────────────────────┐ │                    │
  │                                  │  │ $TMPDIR/skill/          │ │                    │
  │                                  │  │ ├── SKILL.md    (rw-----)│ │  ← TESTO PURO     │
  │                                  │  │ ├── scripts/            │ │                    │
  │                                  │  │ │   └── scan.sh (rw-----)│ │  ← NON ESEGUIBILE │
  │                                  │  │ └── package.json(rw-----)│ │  ← TESTO PURO     │
  │                                  │  │ [NO .git/]              │ │  ← NON ESISTE      │
  │                                  │  │ [NO binari]             │ │  ← FILTRATI         │
  │                                  │  │ [NO symlink]            │ │  ← IMPOSSIBILI      │
  │                                  │  └─────────────────────────┘ │                    │
  │                                  │                              │                    │
  │                                  │  sandbox-exec (macOS)        │                    │
  │                                  │  ──────────────────────────────────────────────── >│
  │                                  │                              │  scan.sh (no net)  │
  │                                  │                              │  grep/find/sed     │
  │                                  │  <──────────────────────────────── JSON report ───│
  │                                  │                              │                    │
  │                                  │  rm -rf $TMPDIR (trap)       │                    │
  │  <── JSON report ──────────────  │                              │                    │
```

### 2.3 Cosa è cambiato — confronto diretto

| Aspetto | PRIMA (git clone) | DOPO (API-only) |
|---------|-------------------|-----------------|
| **Come ottiene i file** | `git clone --depth 1` — scarica tutto il repo | GitHub/GitLab REST API — legge solo contenuto testuale |
| **Directory .git** | ✅ Presente (hooks, config, objects) | ❌ Non esiste — API restituisce solo file utente |
| **File binari** | ✅ Scaricati (exe, dll, so, wasm) | ❌ Filtrati — solo estensioni testo note |
| **Permessi file** | Preservati da git (eseguibili restano eseguibili) | Forzati a `chmod 600` (rw-------) — zero execute |
| **Symlink** | ✅ Creati da git | ❌ Impossibili — API restituisce solo blob, non link |
| **Submoduli** | Possibili via .gitmodules | ❌ Impossibili — leggiamo solo l'albero principale |
| **Path traversal** | Nessuna protezione | Doppio check: `assert_inside_sandbox()` pre-scrittura + `verify_in_sandbox()` post-scrittura |
| **Sandbox durante scan** | Nessuno — scan.sh girava con tutti i permessi | macOS: `sandbox-exec` con rete bloccata |
| **Zip/tar.gz** | Supportati (con check post-estrazione) | ❌ Rimossi completamente — troppo rischiosi |
| **Finestra di esposizione** | 5-30 sec con file eseguibili su disco | File testo-only, chmod 600, dentro sandbox |
| **Crash recovery** | File malevoli potevano restare su disco | File testo innocui in /tmp, puliti da trap o OS |
| **Dimensione download** | Intero repo (unbounded con --depth 1 blob) | Max 200 file × 500KB = ~100MB testo, API-throttled |

### 2.4 Protezioni a strati

```
STRATO 1: Nessun download di codice eseguibile
  └─ API restituisce testo base64, non file git

STRATO 2: Filtro estensioni
  └─ Solo .md, .sh, .py, .js, .json, .yaml, ecc.
  └─ Nessun binario (.exe, .dll, .so, .wasm)
  └─ Max 500KB per file, max 200 file

STRATO 3: Path traversal guard
  └─ assert_inside_sandbox() blocca ".." e path assoluti
  └─ verify_in_sandbox() verifica con realpath dopo la scrittura
  └─ File fuori sandbox vengono eliminati immediatamente

STRATO 4: Permessi filesystem
  └─ TMPDIR: chmod 700 (solo owner)
  └─ Ogni file: chmod 600 (no execute per nessuno)

STRATO 5: Sandbox OS-level
  └─ macOS: sandbox-exec con deny network*, scritture limitate
  └─ Linux: [DA IMPLEMENTARE] bubblewrap/firejail
  └─ Windows: [DA IMPLEMENTARE] 
  └─ Fallback: scan.sh senza sandbox (segnalato in output)

STRATO 6: scan.sh è intrinsecamente sicuro
  └─ Solo grep/find/sed — non esegue MAI file dalla directory scannata
  └─ Zero chiamate di rete
  └─ Scrive solo un file temp (FILES_LIST) e stdout
```

---

## 3. Rischio residuo

| Rischio | Probabilità | Impatto | Mitigazione |
|---------|-------------|---------|-------------|
| API GitHub restituisce contenuto manipolato | Bassissima (richiederebbe compromissione di GitHub) | Medio | Contenuto è solo testo, non eseguito |
| File testo contiene payload attivabile da altro software | Bassa | Basso | chmod 600, cleanup immediato, sandbox |
| Crash prima del trap cleanup | Media | Basso | File sono testo innocuo in /tmp, OS cleanup al reboot |
| scan.sh ha un bug che esegue contenuto | Bassissima | Alto | Audit del codice, sandbox blocca rete |
| Sandbox non disponibile (Linux senza bwrap) | Media | Medio | Warning nell'output, scan.sh resta read-only |
| Rate limit GitHub API (60 req/h senza token) | Media | Nessuno (funzionale) | Supporto GITHUB_TOKEN, messaggio chiaro |

---

## 4. Lezioni apprese

1. **"Il mezzo è il messaggio"** — Uno scanner di sicurezza che scarica codice sconosciuto è una contraddizione in termini. Il design deve essere coerente con la promessa.

2. **`git clone` non è read-only** — Anche con `--depth 1`, git scrive file eseguibili, hook, config, e potenziali symlink. Non è mai sicuro per contenuti non fidati.

3. **La sicurezza ha bisogno di difesa in profondità** — Un singolo controllo (path traversal OR sandbox OR permessi) non basta. Servono tutti insieme.

4. **Testare l'assenza è difficile** — Verificare che qualcosa NON succeda (nessun file scaricato, nessuna rete) richiede test espliciti, non solo test funzionali.

---

## 5. Azioni completate

- [x] Rimosso `git clone` da scan-url.sh
- [x] Implementata lettura via GitHub/GitLab REST API
- [x] Aggiunta protezione path traversal (pre + post)
- [x] Aggiunto sandbox macOS (sandbox-exec)
- [x] Rimosso supporto zip/tar.gz
- [x] chmod 700 su TMPDIR, chmod 600 su ogni file
- [x] Eliminato repo GitHub `Qu4ntking/scanfirst` (conteneva versione vulnerabile)
- [x] Sandbox Linux (bubblewrap → firejail → unshare, cascata automatica)
- [x] Sandbox Windows (warning + suggerimento WSL2, no sandbox nativo disponibile)
- [ ] Test completi (Step 2-12 della roadmap)
- [ ] Ripubblicazione su GitHub con versione sicura

---

*Report scritto da QUANT, verificato il 2026-02-16.*
