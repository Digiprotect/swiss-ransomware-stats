#!/usr/bin/env python3
"""
Statistiques des attaques ransomware en Suisse, pour le site de Digiprotect.

Ce programme :
  1. récupère les annonces publiées par les groupes de hackers, via RansomLook
     (données sous licence CC BY 4.0, usage commercial autorisé avec citation) ;
  2. repère celles qui concernent la Suisse, en trois étapes :
       a. un site web en .ch ou .swiss ;
       b. une mention explicite de la Suisse dans la description ;
       c. (facultatif) une correspondance exacte dans Zefix, le registre du commerce suisse ;
  3. écrit uniquement des chiffres anonymes dans docs/data.json (aucun nom de victime).

Utilisation :
  python build_data.py                         # mise à jour normale
  python build_data.py --input exemple.json    # test avec un fichier local
  python build_data.py --liste check_list.csv       # en plus, liste privée pour contrôle (ne jamais publier)

Zefix est utilisé seulement si les variables ZEFIX_USER et ZEFIX_PASS existent.
"""

import argparse
import base64
import calendar
import csv
import datetime as dt
import hashlib
import json
import os
import re
import sys
import time
import unicodedata
import urllib.error
import urllib.request
from collections import Counter

RANSOMLOOK_API = "https://www.ransomlook.io/api"
ZEFIX_API = "https://www.zefix.admin.ch/ZefixPublicREST/api/v1"
USER_AGENT = "Digiprotect-stats/1.0 (+https://www.digiprotect.ch)"

ICI = os.path.dirname(os.path.abspath(__file__))
SORTIE = os.path.join(ICI, "docs", "data.json")
CACHE_ZEFIX = os.path.join(ICI, "cache", "zefix_cache.json")

# Domaine suisse : quelque chose.ch ou quelque chose.swiss
RE_DOMAINE_CH = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:ch|swiss)\b(?![.\-][a-z0-9])", re.I)

# Mention explicite de la Suisse dans la description
RE_MENTION_CH = re.compile(
    r"\b(switzerland|suisse|schweiz|svizzera|swiss|helvetia|helvetic)\b", re.I
)

# Formes juridiques suisses typiques (pour décider si une vérification Zefix vaut la peine)
RE_FORME_JURIDIQUE = re.compile(
    r"\b(ag|sa|s\.a\.|gmbh|sarl|s[aà]rl|sagl|genossenschaft|stiftung|fondation|cooperative|holding)\b\.?\s*$",
    re.I,
)

# Domaines qui indiquent clairement un autre pays : pas de vérification Zefix
RE_DOMAINE_ETRANGER = re.compile(
    r"\b[a-z0-9-]+\.(de|at|fr|it|li|uk|co\.uk|nl|be|lu|es|pt|pl|cz|us|ca|au|br|mx|jp|cn|in|za|se|dk|no|fi|ie|gr|tr|ro|hu|sk|si|hr|ar|cl|co|pe|nz|sg|hk|tw|kr|il|ae)\b",
    re.I,
)


# ---------------------------------------------------------------- outils

def normaliser(nom):
    """Met un nom sous une forme comparable : minuscules, sans accents ni ponctuation."""
    nom = unicodedata.normalize("NFKD", nom or "").encode("ascii", "ignore").decode()
    nom = nom.lower()
    nom = re.sub(r"https?://", "", nom)
    nom = re.sub(r"\.(ch|swiss|com|net|org|io)\b", " ", nom)
    nom = re.sub(r"[^a-z0-9]+", " ", nom)
    return " ".join(nom.split())


def hacher(texte):
    return hashlib.sha256(texte.encode()).hexdigest()[:20]


def lire_date(valeur):
    """Les dates RansomLook existent sous plusieurs formats : on garde le jour."""
    if not valeur:
        return None
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", str(valeur))
    if not m:
        return None
    try:
        return dt.date(int(m[1]), int(m[2]), int(m[3]))
    except ValueError:
        return None


def http_json(url, donnees=None, auth=None, essais=4):
    entetes = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    corps = None
    if donnees is not None:
        corps = json.dumps(donnees).encode()
        entetes["Content-Type"] = "application/json; charset=utf-8"
    if auth:
        jeton = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
        entetes["Authorization"] = f"Basic {jeton}"
    for essai in range(essais):
        try:
            req = urllib.request.Request(url, data=corps, headers=entetes)
            with urllib.request.urlopen(req, timeout=120) as rep:
                return json.loads(rep.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and essai < essais - 1:
                time.sleep(10 * (essai + 1))
                continue
            raise
        except (urllib.error.URLError, TimeoutError):
            if essai < essais - 1:
                time.sleep(10 * (essai + 1))
                continue
            raise


# ---------------------------------------------------------------- récupération

def mois_a_couvrir(nb_mois, aujourd_hui):
    mois = []
    a, m = aujourd_hui.year, aujourd_hui.month
    for _ in range(nb_mois):
        mois.append((a, m))
        m -= 1
        if m == 0:
            a, m = a - 1, 12
    return list(reversed(mois))


def recuperer_ransomlook(nb_mois, aujourd_hui):
    """Récupère les annonces mois par mois (pour ménager le service gratuit)."""
    annonces = []
    for a, m in mois_a_couvrir(nb_mois, aujourd_hui):
        debut = dt.date(a, m, 1)
        fin = dt.date(a, m, calendar.monthrange(a, m)[1])
        url = f"{RANSOMLOOK_API}/posts/period/{debut}/{fin}"
        lot = http_json(url) or []
        print(f"  {a}-{m:02d} : {len(lot)} annonces dans le monde", file=sys.stderr)
        annonces.extend(lot)
        time.sleep(3)
    return annonces


# ---------------------------------------------------------------- Zefix

class Zefix:
    def __init__(self):
        self.user = os.environ.get("ZEFIX_USER")
        self.mdp = os.environ.get("ZEFIX_PASS")
        self.actif = bool(self.user and self.mdp)
        self.cache = {}
        if os.path.exists(CACHE_ZEFIX):
            with open(CACHE_ZEFIX, encoding="utf-8") as f:
                self.cache = json.load(f)

    def est_suisse(self, nom):
        """Vrai si une entreprise active porte exactement ce nom au registre du commerce."""
        cle = hacher(normaliser(nom))
        if cle in self.cache:
            return self.cache[cle]
        if not self.actif:
            return False
        try:
            resultats = http_json(
                f"{ZEFIX_API}/company/search",
                {"name": nom, "activeOnly": True},
                auth=(self.user, self.mdp),
            ) or []
        except urllib.error.HTTPError as e:
            if e.code == 404:  # Zefix répond 404 quand il ne trouve rien
                resultats = []
            else:
                print(f"  Zefix indisponible ({e.code}), étape ignorée", file=sys.stderr)
                self.actif = False
                return False
        cible = normaliser(nom)
        trouve = any(normaliser(r.get("name", "")) == cible for r in resultats)
        self.cache[cle] = trouve
        time.sleep(0.5)
        return trouve

    def sauver(self):
        os.makedirs(os.path.dirname(CACHE_ZEFIX), exist_ok=True)
        with open(CACHE_ZEFIX, "w", encoding="utf-8") as f:
            json.dump(self.cache, f)


# ---------------------------------------------------------------- détection

def detecter_suisse(annonce, zefix):
    """Renvoie la méthode de détection ('domaine', 'mention', 'registre') ou None."""
    titre = annonce.get("post_title") or ""
    site = annonce.get("website") or ""
    description = annonce.get("description") or ""

    # a. site web suisse (dans le site, le titre ou la description)
    for texte in (site, titre, description):
        if RE_DOMAINE_CH.search(texte.lower()):
            return "domaine"

    # Un domaine étranger explicite exclut les étapes suivantes
    if RE_DOMAINE_ETRANGER.search(f"{site} {titre}".lower()):
        return None

    # b. la description mentionne la Suisse
    if RE_MENTION_CH.search(description):
        return "mention"

    # c. nom avec forme juridique suisse, trouvé tel quel au registre du commerce
    nom = titre.strip()
    if RE_FORME_JURIDIQUE.search(nom) and len(normaliser(nom)) >= 6:
        if zefix.est_suisse(nom):
            return "registre"
    return None


# Type d'organisation, deviné à partir du nom puis de la description (aucun nom n'est publié)
SECTEURS = [
    ("Administration publique", r"\b(commune|gemeinde|stadt|ville de|municipal|canton|kanton|administration|verwaltung des|amt f[uü]r)\b|\.admin\.ch|\b(?:[a-z0-9-]+\.)+(zh|be|lu|ur|sz|ow|nw|gl|zg|fr|so|bs|bl|sh|ar|ai|sg|gr|ag|tg|ti|vd|vs|ne|ge|ju)\.ch\b"),
    ("Santé", r"\b(clinique|klinik|clinic|h[oô]pital|hospital|spital|m[ée]dical|medizin|dental|dentaire|zahnarzt|pharma\w*|apotheke|pharmacie|sant[ée]|health\w*|praxis|ems|pflege\w*|physio\w*|laborator\w*)\b"),
    ("Juridique", r"\b(avocats?|anw[aä]lte?|rechtsanw\w*|law|legal|notaires?|notar\w*|attorneys?)\b"),
    ("Fiduciaire et comptabilité", r"\b(fiduciaire|treuhand\w*|fiduciaria|accounting|comptab\w*|revision\w*|tax|steuer\w*)\b"),
    ("Finance et assurance", r"\b(bank|banque|banca|finance|financial|capital|invest\w*|asset|wealth|verm[oö]gen\w*|versicherung\w*|assurances?|insurance|courtage)\b"),
    ("Construction et architecture", r"(\bbau(?!m)\w*|\w+bau\b|\bconstruction\w*|\barchitect\w*|\barchitekt\w*|\bing[ée]nieur\w*|\bg[ée]nie civil|\bsanit[aä]r\w*|\bchauffage|\bheizung|\bmenuiserie|\bschreinerei|\bzimmerei|\bmaçonnerie)"),
    ("Immobilier", r"\b(immobili\w*|real estate|r[ée]gie|liegenschaft\w*|property|properties)\b"),
    ("Industrie", r"\b(manufactur\w*|industri\w*|mechani\w*|m[ée]canique|metall\w*|maschinen\w*|machines?|fabrication|fabrik|plastics?|kunststoff\w*|engineering|precision|pr[ée]cision|horlog\w*|uhren|watch\w*|chemi\w*|chimie)\b"),
    ("Informatique et technologie", r"\b(software|informatique|it services|technolog\w*|digital|systems|solutions|data|cloud|telecom\w*|computer\w*|cyber)\b"),
    ("Énergie", r"\b(energie|energy|[ée]nergie|solar|solaire|elektr\w*|[ée]lectri\w*|power|strom)\b"),
    ("Transport et logistique", r"\b(transport\w*|logisti\w*|spedition|freight|cargo|shipping)\b"),
    ("Éducation", r"\b([ée]cole|schule|school|universit\w*|hochschule|college|gymnase|formation|education|bildung)\b"),
    ("Hôtellerie et restauration", r"\b(h[oô]tel\w*|restaurant\w*|gastro\w*|tourism\w*|tourisme)\b"),
    ("Commerce", r"\b(retail|shop|store|commerce|handel\w*|distribution|trading|grossiste|wholesale|vente)\b"),
    ("Fondations et associations", r"\b(stiftung|fondation|foundation|association|verein|fondazione)\b"),
]
SECTEURS = [(nom, re.compile(motif, re.I)) for nom, motif in SECTEURS]


def deviner_secteur(nom, site, description):
    for texte in (f"{nom} {site}", description):
        for secteur, motif in SECTEURS:
            if motif.search(texte or ""):
                return secteur
    return "Organisation"


# ---------------------------------------------------------------- calculs

def calculer(annonces, zefix, aujourd_hui, nb_mois, chemin_liste=None):
    victimes = []      # victimes suisses dédoublonnées
    deja_vues = {}     # nom normalisé -> dernière date
    monde_par_mois = Counter()
    monde_12m = 0
    debut_12m = aujourd_hui - dt.timedelta(days=365)

    annonces = sorted(annonces, key=lambda p: str(p.get("discovered", "")))
    for p in annonces:
        jour = lire_date(p.get("discovered"))
        if not jour or jour > aujourd_hui:
            continue
        monde_par_mois[jour.strftime("%Y-%m")] += 1
        if jour > debut_12m:
            monde_12m += 1

        methode = detecter_suisse(p, zefix)
        if not methode:
            continue
        cle = normaliser(p.get("post_title") or p.get("website") or "")
        if not cle:
            continue
        precedente = deja_vues.get(cle)
        deja_vues[cle] = jour
        # Même victime annoncée à nouveau dans les 6 mois (autre groupe, republication) : on ne compte qu'une fois
        if precedente and (jour - precedente).days < 180:
            continue
        victimes.append({
            "jour": jour,
            "groupe": (p.get("group_name") or "inconnu").strip(),
            "methode": methode,
            "nom": p.get("post_title") or "",
            "site": p.get("website") or "",
            "secteur": deviner_secteur(p.get("post_title") or "", p.get("website") or "", p.get("description") or ""),
        })

    # Liste privée de contrôle (jamais publiée)
    if chemin_liste:
        with open(chemin_liste, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, delimiter=";")
            w.writerow(["date", "groupe", "methode", "secteur", "nom", "site"])
            for v in victimes:
                w.writerow([v["jour"], v["groupe"], v["methode"], v["secteur"], v["nom"], v["site"]])

    # Séries mensuelles
    liste_mois = [f"{a}-{m:02d}" for a, m in mois_a_couvrir(nb_mois, aujourd_hui)]
    ch_par_mois = Counter(v["jour"].strftime("%Y-%m") for v in victimes)

    def entre(debut, fin):
        return [v for v in victimes if debut < v["jour"] <= fin]

    v12 = entre(debut_12m, aujourd_hui)
    v12_prec = entre(debut_12m - dt.timedelta(days=365), debut_12m)
    v30 = entre(aujourd_hui - dt.timedelta(days=30), aujourd_hui)

    evolution = None
    if v12_prec:
        evolution = round((len(v12) - len(v12_prec)) / len(v12_prec) * 100)

    groupes = Counter(v["groupe"] for v in v12).most_common()
    top = [{"groupe": g, "victimes": n} for g, n in groupes[:8]]
    autres = sum(n for _, n in groupes[8:])

    return {
        "mise_a_jour": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": {"nom": "RansomLook", "url": "https://www.ransomlook.io", "licence": "CC BY 4.0"},
        "indicateurs": {
            "victimes_12_mois": len(v12),
            "victimes_12_mois_precedents": len(v12_prec),
            "evolution_pourcent": evolution,
            "victimes_30_jours": len(v30),
            "groupes_actifs_12_mois": len(groupes),
            "part_mondiale_pourcent": round(len(v12) / monde_12m * 100, 1) if monde_12m else None,
        },
        "par_mois": [{"mois": m, "victimes": ch_par_mois.get(m, 0)} for m in liste_mois],
        "groupes_12_mois": top,
        "autres_groupes_12_mois": autres,
        # 10 dernières victimes : uniquement date, type d'organisation et groupe (aucun nom, aucun site)
        "dernieres_attaques": [
            {"date": v["jour"].isoformat(), "secteur": v["secteur"], "groupe": v["groupe"]}
            for v in sorted(victimes, key=lambda v: v["jour"], reverse=True)[:10]
        ],
        "methodes_detection": dict(Counter(v["methode"] for v in victimes)),
    }


# ---------------------------------------------------------------- programme

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", help="fichier JSON local au lieu de l'API (pour tester)")
    ap.add_argument("--mois", type=int, default=int(os.environ.get("MOIS", 25)),
                    help="nombre de mois récupérés (25 = 2 ans + mois en cours)")
    ap.add_argument("--liste", help="écrit une liste privée des victimes détectées (CSV) pour contrôle")
    ap.add_argument("--aujourdhui", help="date de référence AAAA-MM-JJ (pour les tests)")
    args = ap.parse_args()

    aujourd_hui = dt.date.fromisoformat(args.aujourdhui) if args.aujourdhui else dt.date.today()

    if args.input:
        with open(args.input, encoding="utf-8") as f:
            annonces = json.load(f)
    else:
        print("Récupération des données RansomLook…", file=sys.stderr)
        annonces = recuperer_ransomlook(args.mois, aujourd_hui)

    zefix = Zefix()
    print("Registre du commerce (Zefix) : " + ("activé" if zefix.actif else "non configuré"), file=sys.stderr)

    resultat = calculer(annonces, zefix, aujourd_hui, args.mois, args.liste)
    zefix.sauver()

    os.makedirs(os.path.dirname(SORTIE), exist_ok=True)
    with open(SORTIE, "w", encoding="utf-8") as f:
        json.dump(resultat, f, ensure_ascii=False, indent=2)

    i = resultat["indicateurs"]
    print(f"Terminé : {i['victimes_12_mois']} victimes suisses sur 12 mois "
          f"({i['victimes_30_jours']} sur 30 jours).", file=sys.stderr)


if __name__ == "__main__":
    main()
