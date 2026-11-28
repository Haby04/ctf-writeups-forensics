# ctf-writeups-forensics
Write-ups de 13 challenges CTF en Forensics (CyLab Security Academy / picoCTF), orientés analyse de fichiers et détection d'incidents

# Write-ups Forensics — CyLab Security Academy (picoCTF)

Résumé de 12 challenges catégorie **Forensics**, orientés analyse de fichiers, décodage et détection d'informations cachées. Réalisés dans le cadre de ma préparation à un poste d'analyste SOC.

---

## 1. Binary Digits

**Concept** : fichier texte représentant une image encodée bit par bit en binaire (0/1).

**Démarche** :
- Vérification que la longueur de la chaîne binaire est un multiple de 8 (sinon la conversion échoue)
- Conversion de chaque groupe de 8 bits en un octet réel
- Identification de la signature JPEG (`FF D8 FF`) dans les premiers octets convertis
- Reconstruction du fichier image à partir des octets

**Outils** : PowerShell (`[convert]::ToByte`, `WriteAllBytes`)

**Flag** : `academy{h1dd3n_1n_th3_b1n4ry_5a7375c5}`

**Leçon** : un fichier `.bin` n'est qu'une convention de nommage — le vrai contenu peut être n'importe quoi. Il faut toujours vérifier la signature réelle (magic bytes) plutôt que de se fier à l'extension.

---

## 2. Hidden in plainsight

**Concept** : stéganographie (steghide) avec mot de passe caché dans un commentaire JPEG, lui-même en Base64 à double couche.

**Démarche** :
```bash
# Analyse hexadécimale pour repérer le segment "Comment" (FF FE) du JPEG
# → contient une chaîne Base64
echo "<chaîne>" | base64 -d
# → révèle "steghide:<chaîne2>"
echo "<chaîne2>" | base64 -d
# → révèle le mot de passe steghide
steghide extract -sf img.jpg -p <mot_de_passe>
```

**Flag** : `academy{h1dd3n_1n_1m4g3_71ae1957}`

**Leçon** : un commentaire JPEG peut contenir n'importe quel texte, y compris des instructions pour extraire d'autres données cachées ailleurs dans le même fichier. Toujours inspecter les segments de métadonnées avant de chercher plus loin.

---

## 3. Corrupted file

**Concept** : en-tête de fichier intentionnellement corrompu (2 octets modifiés).

**Démarche** :
- Analyse hexadécimale révélant `5C 78` au lieu de la signature JPEG `FF D8`
- Chargement des octets en mémoire, correction des 2 premiers octets, réécriture du fichier

**Outils** : PowerShell (`Format-Hex`, `ReadAllBytes`, `WriteAllBytes`)

**Flag** : `academy{r3st0r1ng_th3_by73s_a6f66bd7}`

**Leçon** : une corruption de fichier n'est pas toujours accidentelle — un en-tête légèrement modifié suffit à rendre un fichier illisible pour un lecteur standard, tout en restant parfaitement récupérable si on connaît la signature attendue.

---

## 4. Riddle Registry

**Concept** : texte-leurre dans le contenu visible d'un PDF, vraie donnée cachée dans les métadonnées internes (`/Author`).

**Démarche** :
```powershell
Select-String -Path "confidential.pdf" -Pattern "/Author|/Title|/Producer"
# → champ /Author contient du Base64 avec un caractère d'échappement PDF (\075 = "=")
```

**Flag** : `academy{puzzl3d_m3tadata_f0und!_606a0ba9}`

**Leçon** : les fichiers PDF ont leur propre syntaxe d'échappement interne (notation octale). Un même caractère peut être représenté différemment selon le format du fichier — il faut connaître ces conventions pour décoder correctement.

---

## 5. Flag in Flame

**Concept** : encodages multiples imbriqués (Base64 → PNG → hexadécimal visible sur l'image).

**Démarche** :
- Nettoyage du Base64 mal formaté (sauts de ligne parasites) avant décodage
- Décodage en octets, identification de la signature PNG (`89 50 4E 47`)
- Lecture d'une chaîne hexadécimale visible directement sur l'image, décodage final

**Flag** : `academy{forensics_analysis_is_amazing_2043dbd1}`

**Leçon** : un même challenge peut combiner plusieurs couches d'encodage différentes — il faut parfois décoder, regarder le résultat, et redécoder encore, sans s'arrêter au premier résultat lisible.

---

## 6. DISKO 1

**Concept** : image disque (.dd) compressée, texte caché directement lisible.

**Démarche** :
```bash
gunzip disko-1.dd.gz
strings disko-1.dd | grep -i "academy{"
```

**Flag** : `academy{1t5_ju5t_4_5tr1n9_19d7626c}`

**Leçon** : avant toute analyse complexe, un simple passage de `strings` sur un fichier binaire peut suffire à révéler une information cachée en clair — un réflexe rapide à toujours essayer en premier.

---

## 7. RED, RED, RED, RED

**Concept** : stéganographie par canal de couleur (LSB — bit de poids faible) sur une image PNG.

**Démarche** :
```bash
sudo gem install zsteg
zsteg red.png
# → b1,rgba,lsb,xy révèle une chaîne Base64 répétée
echo "<chaîne>" | base64 -d
```

**Flag** : `academy{r3d_1s_th3_ult1m4t3_cur3_f0r_54dn355_}`

**Leçon** : les données peuvent être cachées dans les bits de poids faible de chaque canal de couleur (Rouge/Vert/Bleu/Alpha) d'une image, invisibles à l'œil nu mais détectables avec un outil spécialisé comme `zsteg`.

---

## 8. Verify

**Concept** : intégrité de fichier via hash cryptographique (SHA-256).

**Démarche** :
```bash
sha256sum files/* | grep <hash_attendu>
./decrypt.sh files/<fichier_trouvé>
```

**Flag** : `academy{trust_but_verify_b6225255}`

**Leçon** : un hash SHA-256 est une empreinte unique d'un fichier — le moindre changement d'un bit change totalement le hash. C'est ainsi qu'on vérifie qu'un fichier téléchargé est authentique et non altéré.

---

## 9. Can Surprise

**Concept** : données encodées dans un QR code.

**Démarche** :
```bash
sudo apt install zbar-tools
zbarimg --raw image.png
```

**Flag** : `academy{p33k_@_b00_a2658a69}`

**Leçon** : un QR code peut encoder n'importe quel texte, pas seulement des URLs. Scanner un QR code avec un téléphone peut déclencher une action (ouvrir un lien, un mail) au lieu d'afficher le contenu brut — risque réel de **quishing**. Toujours décoder le contenu brut avant d'agir.

---

## 10. Secret of the Polyglot

**Concept** : fichier polyglotte, valide simultanément en PDF et en PNG.

**Démarche** :
```bash
xdg-open flag2of2-final.pdf
cp flag2of2-final.pdf flag.png
xdg-open flag.png
xxd flag2of2-final.pdf | head
```

**Flag** : `academy{f1u3n7_1n_pn9_&_pdf_96385309}`

**Leçon** : un fichier est identifié par ses magic bytes (signature en en-tête), pas par son extension. Les polyglottes servent parfois à contourner des filtres de sécurité basés uniquement sur l'extension déclarée.

---

## 11. CanYouSee / Information

**Concept** : données cachées dans les métadonnées EXIF, encodées en Base64.

**Démarche** :
```bash
exiftool image.jpg
echo "<chaîne_trouvée>" | base64 -d
```

**Flags** :
- `academy{ME74D47A_HIDD3N_b65fe5f7}`
- `academy{the_m3tadata_1s_modified}`

**Leçon** : les métadonnées (appareil photo, date, GPS, auteur, commentaires) sont une source classique de fuite d'informations, et facilement modifiables — jamais une preuve d'authenticité. Toujours les nettoyer avant de partager un fichier (`exiftool -all= image.jpg`).

---

## 12. WPA-ing Out

**Concept** : craquage d'un mot de passe Wi-Fi WPA-PSK à partir d'une capture réseau (4-way handshake).

**Démarche** :
```bash
sudo gzip -d /usr/share/wordlists/rockyou.txt.gz
aircrack-ng -w /usr/share/wordlists/rockyou.txt wpa-ing_out.pcap
```

**Résultat** : `KEY FOUND! [ mickeymouse ]`

**Flag** : `academy{mickeymouse}`

**Leçon** : la sécurité du Wi-Fi WPA2 dépend entièrement de la robustesse du mot de passe. Capturer la poignée de main suffit pour un craquage hors ligne par dictionnaire, une attaque indétectable par la victime. D'où l'intérêt de mots de passe longs et du passage à WPA3.

---

## 13. Glory of the Garden

**Concept** : données cachées après la fin logique d'un fichier JPEG (après le marqueur `FF D9`).

**Démarche** :
```bash
strings garden.jpg | grep -i academy
binwalk garden.jpg
```

**Flag** : `academy{more_than_m33ts_the_3y3caff56ca}`

**Leçon** : un visualiseur de fichier s'arrête à la fin logique du format et ignore tout ce qui suit — on peut donc ajouter des données supplémentaires sans altérer l'affichage. `strings`/`binwalk` révèlent ce qu'un affichage normal ne montre jamais.

---

## Méthodologie générale (réflexes forensiques sur un fichier suspect)

1. **Identifier le vrai type** : `file`, vérifier les magic bytes (`xxd`)
2. **Vérifier l'intégrité** : `sha256sum`
3. **Métadonnées** : `exiftool`
4. **Texte caché en clair** : `strings`
5. **Fichiers imbriqués** : `binwalk` (+ extraction `-e`)
6. **Structure brute** : éditeur hexadécimal (`xxd`, `Format-Hex`)
7. **Encodages** : reconnaître et décoder le Base64, l'hexadécimal, etc.
8. **Jamais faire confiance à l'extension** ni à l'apparence du fichier

## Outils utilisés

| Outil | Usage |
|---|---|
| `sha256sum` | calcul / vérification de hash |
| `zbarimg` | décodage de QR codes |
| `exiftool` | lecture des métadonnées |
| `strings` | extraction de texte lisible d'un binaire |
| `xxd` / `Format-Hex` | inspection hexadécimale |
| `binwalk` | détection/extraction de fichiers imbriqués |
| `zsteg` | stéganographie par canal de couleur (PNG/BMP) |
| `steghide` | stéganographie classique avec mot de passe |
| `base64` | décodage Base64 |
| `aircrack-ng` | craquage de clés WPA/WPA2 |
| Wireshark | analyse de capture réseau (.pcap) |

## Lien avec ISO/IEC 27001 (Annexe A)

| Challenge | Contrôle associé |
|---|---|
| Verify | 8.7 (protection contre les logiciels malveillants), intégrité |
| CanYouSee / Information | 5.12 (classification), 8.12 (prévention des fuites de données) |
| Secret of the Polyglot | 8.7, contrôle des formats de fichiers |
| WPA-ing Out | 8.20 (sécurité des réseaux), 5.17 (authentification) |
| Glory of the Garden | 8.12 (prévention des fuites de données) |

---

*Challenges réalisés sur CyLab Security Academy (anciennement picoCTF), plateforme gratuite créée par Carnegie Mellon University.*
