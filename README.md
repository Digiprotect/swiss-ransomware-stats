# Page « Attaques ransomware en Suisse »

## Comment ça fonctionne

1. Chaque nuit, GitHub lance le programme `build_data.py`.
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


## Source et licence

Données : RansomLook (ransomlook.io), licence CC BY 4.0. La mention de la source est déjà présente sur la page et doit y rester.
