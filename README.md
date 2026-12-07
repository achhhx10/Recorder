# Recorder — démonstration supervisée

> **Publication.** Développé en local avant publication (décembre 2026). Enregistreur autonome, aucune donnée ne sort de la machine.

Enregistreur de navigation **local et autonome**. Il enregistre un parcours réel
(clics, saisies, survols, fichiers, réseau, instantanés de page, captures) et sert
de **source de vérité** pour écrire l'automatisation ensuite.

Aucune donnée ne sort de cette machine, rien n'est versionné, aucun secret n'est
écrit sur disque.

## Démarrer

```bash
cd ~/Desktop/Recorder
./navrec start jobup            # Chrome + démon supervisé, sur about:blank
./navrec status jobup           # état + alerte si l'enregistrement est mort
./navrec health jobup           # témoin de vie (code 1 si inactif)
./navrec tabs jobup             # onglets suivis (t1, t2, …)
./navrec stop                   # arrêter le démon (Chrome reste ouvert)
./navrec close                  # fermer l'instance Chrome de travail
```

Le profil Chrome par défaut est `~/chrome-apply` (surcharge : `NAVREC_PROFILE`).
Le recorder ne navigue **pas** à votre place : vous ouvrez les pages vous-même.

`start` enregistre la session courante dans `sessions/.current` : `stop`, `close`,
`open` et `cmd` s'y réfèrent, plus besoin de répéter le nom. Et `start` refuse de
démarrer si une autre session enregistre déjà (`NAVREC_FORCE=1` pour forcer).

`./navrec close` ne ferme **que** l'instance qui écoute CDP sur le port : vos
fenêtres Chrome personnelles ne sont pas touchées.

### Le démon ne peut plus mourir en silence

Deux garde-fous :

1. **veille externe** : si le processus Python meurt (kill, OOM, crash), il est
   relancé automatiquement (et une notification macOS le signale) ;
2. **superviseur interne** : si la connexion CDP tombe, il se rattache sans
   perdre la session.

Un arrêt **volontaire** (`stop`, `close`, SIGTERM) vide d'abord ce qui est en vol
(dernier `drain`, instantané, consignes) et l'écrit dans le journal. Si malgré
tout plus rien n'est enregistré, `./navrec status` le dit en majuscules.

## Pendant la démonstration

| Touche | Usage |
|---|---|
| **Alt+N** | consigne **sur un champ** : cliquez d'abord dans le champ, puis Alt+N, tapez, Entrée |
| **Alt+E** | consigne **d'étape** (sans champ) |
| **Alt+S** | capture **pleine page** immédiate (badge de confirmation) |
| **Échap** | annuler le panneau |

Une consigne est liée au champ par son identifiant stable (`#id`, `[name=…]`,
`[data-cy=…]`, chemin CSS) + son libellé + sa section — pas par sa position.

**Alt+N sert à dire l'intention, pas à décrire la page.** Les champs, les
libellés, les valeurs et les options sont relevés automatiquement
(`pages.jsonl`) : inutile de surligner une zone pour qu'elle soit lisible plus
tard. Gardez l'annotation pour ce qui ne se devine pas — une règle métier, une
exception, un piège de formulaire.

## Ce qui est enregistré

| Catégorie | Détail |
|---|---|
| clics | cible décrite, position, modificateurs |
| survols | `mouseover/out` avec **dwell ≥ 150 ms** (menus au survol) |
| saisies | valeur finale du champ, type d'événement |
| focus / blur | quel champ, dans quel ordre |
| fichiers | nom du fichier déposé, emplacement |
| navigation | URL réelle par frame, onglet ouvert et son ouvreur |
| **onglets** | identifiant `t1…t<n>`, `target_id` Chrome, ouvreur |
| **instantanés** | état **structuré** de la page : champs + libellés + valeurs, `data-cy`, liens |
| **envois** | `submitted` (formulaire) et `api_write` (+ `body_status`) |
| réseau | méthode, URL, statut, type, en-têtes et corps **expurgés** |
| captures | pleine page, aux transitions de page (voir plus bas) |

**Jamais enregistré** : mot de passe, code à usage unique, cookies, jetons
d'autorisation, adresses e-mail (longueur seule). Les corps de requête portant
`password=`/`token=` sont masqués, et une adresse e-mail est remplacée partout
par `«email»` (`NAVREC_KEEP_EMAIL=1` désactive ce dernier masquage, débogage
uniquement).

Chaque enregistrement porte `seq` (ordre global), `t` (horodatage unifié en
secondes) et `tab` (onglet) : la trace se relit sans deviner.

## Captures d'écran

Une capture par clic ne servait à rien et pesait lourd (90 Mo pour 48 min).
`NAVREC_SHOTS` règle la politique :

| Valeur | Captures |
|---|---|
| `smart` *(défaut)* | transitions de page, envois, sélections, consignes |
| `all` | une capture par clic / frappe / changement (ancien comportement) |
| `off` | aucune capture automatique (les consignes restent prises) |

Les captures sont pleine page, et dédoublonnées quand l'onglet et l'URL n'ont pas
changé.

## Où

```
sessions/<session>/
├── events.jsonl    actions + réseau, dans l'ordre (seq)
├── pages.jsonl     instantanés structurés de chaque page
├── notes.jsonl     consignes + captures manuelles
├── steps.jsonl     captures liées à l'état de la page
├── state.json      dernier état observé
├── daemon.json     témoin de vie (pid, état, dernier battement)
├── tabs.json       correspondance target Chrome → t1, t2, …
└── shots/          PNG pleine page
```

`sessions/` contient des **données personnelles** (nom, téléphone, lettre) :
ne pas diffuser, ne pas committer.

## Fichiers

| Fichier | Rôle |
|---|---|
| `navrec` | lanceur (Chrome + démon) |
| `navrec.py` | démon CDP : injection, file d'événements, instantanés, captures, annotations |
| `test-page.html` | page de contrôle (formulaire factice) pour vérifier l'installation |

## Commandes du démon

```bash
./navrec open <url>                      # ouvrir un onglet
./navrec snapshot                        # forcer un instantané structuré
./navrec cmd '{"op":"tabs"}'             # commande brute
./navrec cmd '{"op":"eval","expr":"…"}'  # lire la page (lecture seule)
```

## Vérifier l'installation

```bash
./navrec start check
NAVREC_SESSION=check ./navrec open "file://$HOME/Desktop/Recorder/test-page.html"
# tapez dans un champ, Alt+N, Alt+S
./navrec notes check && ./navrec shots check
grep -c . sessions/check/pages.jsonl     # instantanés présents ?
./navrec health check                    # enregistrement actif ?
./navrec close
```

## Relire une trace

```bash
# ce qui a été envoyé, et quand
grep -E '"kind": "(submitted|api_write)"' sessions/jobup/events.jsonl

# le bruit publicitaire est marqué, pas supprimé
grep -c '"tracking": true' sessions/jobup/events.jsonl
```

## Limites connues

- **shadow DOM** : non traversé (les composants qui cachent leur DOM interne) ;
- **iframes cross-origin (OOPIF)** : l'injection peut échouer et est journalisée ;
- **2FA / OTP** : enregistré comme une étape, mais le rejeu devra s'arrêter et
  vous rendre la main ;
- **drag & drop** sans `input[type=file]` : capturé, pas encore rejouable ;
- **upload de fichier** : seul le **nom** est enregistré (le contenu est géré par
  le projet qui génère les documents).
