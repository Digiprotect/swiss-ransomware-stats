# Page « Attaques ransomware en Suisse » : mise en place

Ce dossier contient tout ce qu'il faut pour afficher sur le site Digiprotect une page de statistiques mise à jour chaque nuit, sans serveur à gérer.

## Comment ça fonctionne

1. Chaque nuit, GitHub (un service gratuit qui héberge du code) lance le programme `build_data.py`.
2. Le programme récupère les annonces publiées par les groupes de hackers via RansomLook, garde uniquement les victimes suisses et calcule des chiffres anonymes.
3. Ces chiffres sont enregistrés dans `docs/data.json`. Aucun nom de victime n'est jamais publié.
4. La page `docs/index.html` affiche ces chiffres. Elle est hébergée gratuitement par GitHub Pages.
5. Sur Odoo, un bloc « Code intégré » affiche cette page dans votre site, comme une fenêtre.

## Contenu du dossier

| Fichier | Rôle |
|---|---|
| `build_data.py` | Le programme qui récupère et trie les données |
| `docs/index.html` | La page de statistiques |
| `.github/workflows/daily_update.yml` | L'instruction qui lance la mise à jour chaque nuit |
| `odoo_embed_code.html` | Le code à coller dans Odoo |

## Mise en place (environ 20 minutes)

**1. Créer un compte GitHub**
Sur github.com, créez un compte gratuit (par exemple au nom de Digiprotect).

**2. Créer le dépôt**
Bouton « New repository ». Nom : `swiss-ransomware-stats`. Choisissez « Public » (obligatoire pour l'hébergement gratuit, et sans risque puisqu'aucune donnée sensible n'y est stockée). Cliquez sur « Create repository ».

**3. Envoyer les fichiers**
Cliquez sur « uploading an existing file » et glissez `build_data.py`, `odoo_embed_code.html`, `README.md`, `.gitignore` et le dossier `docs`. Validez avec « Commit changes ».

Le dossier `.github` est souvent caché sur Mac et Windows. Le plus simple : « Add file » puis « Create new file », tapez comme nom `.github/workflows/daily_update.yml`, collez le contenu du fichier du même nom et validez.

**4. Activer la page**
Dans le dépôt : « Settings », puis « Pages ». Sous « Branch », choisissez `main` et le dossier `/docs`, puis « Save ». Après une ou deux minutes, l'adresse de la page s'affiche (du type `https://votre-compte.github.io/swiss-ransomware-stats/`).

**5. Lancer la première mise à jour**
Onglet « Actions ». Si GitHub le demande, autorisez les workflows. Cliquez sur « Daily update », puis « Run workflow ». Comptez quelques minutes. Ensuite, la mise à jour se fera seule chaque nuit.

**6. Ajouter la page dans Odoo**
Ouvrez `odoo_embed_code.html`, remplacez `VOTRE-COMPTE` par votre nom d'utilisateur GitHub. Dans Odoo, créez la page, passez en mode édition, glissez un bloc « Code intégré » (Embed Code) et collez-y le code. Enregistrez.

**7. Ajouter votre propre texte dans Odoo (important pour Google)**
Google lit mal le contenu d'une fenêtre intégrée. Écrivez donc directement dans Odoo, au-dessus de la fenêtre, un titre et quelques phrases (par exemple un commentaire mensuel sur la tendance). C'est ce texte qui fera remonter la page dans les recherches.

## Facultatif : le registre du commerce (Zefix)

Sans Zefix, le programme détecte déjà les victimes suisses grâce aux sites en .ch ou .swiss et aux mentions de la Suisse. Zefix permet en plus de retrouver les entreprises suisses qui ont un site en .com.

L'accès à l'API Zefix est gratuit, mais il faut demander des identifiants à l'Office fédéral du registre du commerce (voir zefix.admin.ch). Une fois reçus, ajoutez-les dans GitHub : « Settings », « Secrets and variables », « Actions », « New repository secret », avec les noms `ZEFIX_USER` et `ZEFIX_PASS`.

## Changer les couleurs

En haut de `docs/index.html`, la partie « Couleurs » contient quelques codes (par exemple `--accent: #1d5fbf;` pour les barres). Remplacez-les par les couleurs du site Digiprotect.

## Vérifier la qualité du tri (sur votre ordinateur)

Si Python est installé, la commande suivante produit une liste privée des victimes détectées, pour contrôler qu'il n'y a pas d'erreurs :

```
python build_data.py --liste check_list.csv
```

Ce fichier contient des noms : ne le publiez jamais et ne l'envoyez pas sur GitHub.

## Source et licence

Données : RansomLook (ransomlook.io), licence CC BY 4.0. La mention de la source est déjà présente sur la page et doit y rester.
