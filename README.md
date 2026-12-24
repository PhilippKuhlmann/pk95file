# PK95 File

Windows-Dateiserver für kleine Netze: ein Samba-Server in der Domäne von PK95 AD mit Freigaben, Rechten über
AD-Gruppen, Papierkorb, Vorgängerversionen im Explorer und Kontingenten.

Teil von PK95 – läuft eigenständig oder unter [PK95 Core](https://github.com/PhilippKuhlmann/pk95core). Mehr auf [pk95.de](https://pk95.de/produkte/file/). Online ausprobieren: [Demo](https://file.demo.pk95.de/) mit Beispieldaten, sie setzt sich jede volle Stunde zurück.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/server-dark.png">
  <img alt="PK95 File: Dateiserver mit Speicherplatz, Sitzungen, Vorgängerversionen und Diensten" src="docs/screenshots/server-light.png">
</picture>

## Funktionen

- **Freigaben für Windows und macOS** als Mitgliedsserver in der Domäne von PK95 AD. Der Beitritt läuft ohne
  Administrator-Kennwort (Offline-Beitritt über PK95 AD).
- **Rechte über AD-Gruppen**: pro Freigabe *Lesen*, *Ändern* oder *Vollzugriff*. Die Rechte gelten als
  NTFS-Rechte für alle Ordner und Dateien darunter, feinere Rechte lassen sich im Explorer setzen.
- **Nur sehen, was man öffnen darf**: Freigaben und Ordner ohne Zugriff blenden sich für den Benutzer aus.
- **Papierkorb pro Freigabe**: Gelöschtes landet je Benutzer im Papierkorb, wird nach einer einstellbaren Zahl von
  Tagen geleert und lässt sich in Core wiederherstellen.
- **Vorgängerversionen** im Explorer (*Eigenschaften → Vorgängerversionen*) aus geplanten Snapshots, mit
  Aufbewahrung nach letzten, täglichen und wöchentlichen Ständen.
- **Kontingente** pro Freigabe: Warnung ab einem Füllstand, auf Wunsch schreibgeschützt bei Überschreitung. Der
  Explorer zeigt das Kontingent als Größe des Laufwerks. Dazu die Belegung pro Benutzer.
- **Sitzungen und offene Dateien** sehen und Sitzungen trennen.
- **Eigene IP-Adresse** im LAN: Der Dateiserver läuft neben dem Domänencontroller im selben LXC.
- **Meldungen an Core** bei Ausfall, gestörter Vertrauensstellung, wenig Speicherplatz, Kontingent und Snapshots.

## Screenshots

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/shares-dark.png">
  <img alt="PK95 File: Freigaben mit Pfad, Rechten, Status und Belegung" src="docs/screenshots/shares-light.png">
</picture>

*Freigaben: UNC-Pfad zum Kopieren, Rechte pro AD-Gruppe, Kontingent-Status und Belegung.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/sessions-dark.png">
  <img alt="PK95 File: Sitzungen und offene Dateien" src="docs/screenshots/sessions-light.png">
</picture>

*Sitzungen: wer mit welchem Rechner verbunden ist, mit Protokoll und Verschlüsselung, darunter die offenen Dateien.*

## Installation über PK95 Core (empfohlen)

PK95 File braucht eine eingerichtete Domäne von **PK95 AD**. Core installiert und verbindet beide.

1. PK95 Core installieren: ein Befehl auf dem Proxmox-Host, siehe
   [PK95 Core → Installation](https://github.com/PhilippKuhlmann/pk95core#installation).
2. Zuerst PK95 AD: In Core links auf **Apps** gehen, unter **Verfügbar** bei „PK95 AD“ auf **Installieren**
   klicken und die Domäne unter *PK95 AD → Domäne* einrichten.
3. Auf dem Proxmox-Host einen eigenen Mountpoint für die Daten anlegen (Container-ID und Größe anpassen):

   ```bash
   pct set 950 -mp0 local-zfs:50,mp=/srv/pk95/files,backup=1
   ```

   Vorgängerversionen brauchen grob das Doppelte der Daten: Auf 50 GB passen etwa 20 bis 25 GB Freigaben.
4. Eine freie IP-Adresse im Netz des LXC wählen, **außerhalb des DHCP-Bereichs** (z. B. `192.0.2.20`, wenn der LXC
   `192.0.2.10` hat). Optional schlägt der Assistent sie vor, wenn sie in der `.env` von Core steht:
   `PK95FILE_DEFAULT_IP=192.0.2.20`.
5. Unter **Apps** bei „PK95 File“ auf **Installieren** klicken.
6. *PK95 File → Dateiserver*: im Einrichtungsassistenten Namen und Adresse eintragen, **IP prüfen** und
   **Dateiserver einrichten**. Core legt in PK95 AD das Computerkonto und den DNS-Eintrag `files.<Domäne>` an und
   lässt den Server beitreten. **Mit Admin-Kennwort beitreten** ist nur der Ausweg, falls der Offline-Beitritt scheitert.
7. *PK95 File → Freigaben*: **Freigabe anlegen**, Name und Rechte pro AD-Gruppe wählen. Papierkorb,
   Vorgängerversionen und Kontingent stellst du pro Freigabe ein.
8. Laufwerke verbinden: `\\files.<Domäne>\<Freigabe>`, von Hand oder für alle per Gruppenrichtlinie in
   *PK95 AD → Gruppenrichtlinien*. Für Macs unter *PK95 File → Dateiserver → Einstellungen*
   **macOS-Unterstützung** einschalten.

Core zieht das Image `ghcr.io/philippkuhlmann/pk95-file`, startet den Container im Core-LXC und spricht über die API
(Port 8445) mit ihm. Die Seiten *Dateiserver*, *Freigaben* und *Sitzungen* erscheinen in der Seitenleiste. Updates
laufen unter **Apps** oder automatisch nach der Update-Regel. Der Container braucht Host-Netz und die Rechte
`NET_ADMIN` und `NET_RAW`: Er legt seine Adresse selbst auf `eth0` und prüft vorher per ARP, dass sie frei ist. Der
Domänencontroller behält Port 445 auf der Adresse des LXC, der Dateiserver antwortet nur auf seiner eigenen.

Core sichert die Einstellungen und das Maschinenkonto, **nicht die Freigaben**: Die liegen auf dem Mountpoint, den das
Proxmox-Backup mitsichert (`backup=1`). Ist die Firewall am LXC mit IP-Filter aktiv, muss die zusätzliche Adresse ins
IPSet `ipfilter-net0`. Mehr dazu: [PK95 Core → LXC einrichten](https://github.com/PhilippKuhlmann/pk95core/blob/main/docs/lxc-setup.md#dateiserver-pk95-file).

## Eigenständig installieren (ohne Core)

Ohne Core verwaltest du den Dateiserver über die eigene Weboberfläche (siehe [Eigenständig mit Oberfläche](#eigenständig-mit-oberfläche)) oder direkt über die JSON-API, beschrieben in
[docs/api.md](docs/api.md). Freigaben verbinden Windows- und Mac-Rechner danach ganz normal.

Voraussetzungen:

- Linux mit Docker, Host-Netz und den Rechten `NET_ADMIN` und `NET_RAW`.
- Eine **Active-Directory-Domäne**. Erprobt ist PK95 AD (Offline-Beitritt ohne Kennwort). Andere Samba- oder
  Windows-Domänen gehen über den Beitritt mit Admin-Kennwort, sind aber nicht getestet.
- Der Domänencontroller muss vom Host aus erreichbar sein: Kerberos (88), LDAP (389), SMB (445), RPC (135 und der
  dynamische Bereich des DCs, bei PK95 AD 49152–49200).
- Eine freie IPv4-Adresse im Netz des Hosts für den Dateiserver, außerhalb des DHCP-Bereichs. Port 445 muss auf
  dieser Adresse frei sein: Ein anderer Samba auf dem Host darf nur an seine eigenen Adressen gebunden sein
  (`bind interfaces only`), nicht an alle (`0.0.0.0:445`).
- Ein Datenordner auf einem **eigenen Dateisystem** (ext4, xfs, zfs oder btrfs) mit `user.*`-Attributen und
  Hardlinks. Liegt er auf demselben Dateisystem wie die Docker-Volumes, lehnt die Einrichtung ab, außer mit
  `"allow_system_disk": true`.

`compose.yaml`:

```yaml
services:
  file:
    image: ghcr.io/philippkuhlmann/pk95-file:1.8.0
    container_name: pk95-file
    restart: unless-stopped
    network_mode: host
    cap_add: [NET_ADMIN, NET_RAW]
    environment:
      PK95FILE_TOKEN: bitte-durch-einen-langen-zufaelligen-token-ersetzen   # mindestens 32 Zeichen
      PK95FILE_DEFAULT_IP: 192.0.2.20                                     # optional: vorgeschlagene Adresse
      TZ: Europe/Berlin
    volumes:
      - file_samba:/var/lib/samba        # Maschinenkonto (secrets.tdb), Samba-Datenbanken
      - file_config:/etc/samba           # erzeugte smb.conf
      - file_data:/var/lib/pk95file      # Einstellungen, Freigaben, Zustand
      - /srv/pk95/files:/srv/files       # die Freigaben selbst (eigenes Dateisystem)

volumes:
  file_samba:
  file_config:
  file_data:
```

Erster Start: `docker compose up -d`. Die API hört auf Port 8445 und erwartet `Authorization: Bearer <PK95FILE_TOKEN>`.
Ohne gesetzten Token antwortet nur `GET /core/health`.

1. Beitrittsdaten holen. Mit PK95 AD (eigenständig mit `PK95AD_TOKEN`):

   ```bash
   curl -s -X POST http://192.0.2.10:8389/api/computers/odj \
     -H "Authorization: Bearer $AD_TOKEN" -H 'Content-Type: application/json' \
     -d '{"name": "files", "dns_hostname": "files.ad.muster.example"}'
   ```

   Die Antwort enthält `odj`, die Beitrittsdaten. Sie enthalten das Kennwort des Computerkontos: nicht speichern.
2. Einrichten (`GET /api/setup` zeigt vorher die vorgeschlagene Adresse und die Prüfung des Datenordners):

   ```bash
   curl -s -X POST http://127.0.0.1:8445/api/setup \
     -H "Authorization: Bearer $FILE_TOKEN" -H 'Content-Type: application/json' \
     -d '{"hostname": "files", "ip": "192.0.2.20", "realm": "ad.muster.example", "workgroup": "MUSTER",
          "dc": {"hostname": "dc1", "ip": "192.0.2.10"}, "odj": "<Beitrittsdaten>"}'
   ```

   Ohne PK95 AD statt `odj`: `"join_user": "Administrator", "join_password": "…"` (wird nicht gespeichert).
   `GET /api/setup` abfragen, bis `state` `ready` ist.
3. Im DNS der Domäne einen A-Eintrag `files.ad.muster.example` → `192.0.2.20` anlegen (bei PK95 AD über
   `/api/dns/zones/…`), damit die Rechner den Server finden.
4. Freigabe anlegen:

   ```bash
   curl -s -X POST http://127.0.0.1:8445/api/shares \
     -H "Authorization: Bearer $FILE_TOKEN" -H 'Content-Type: application/json' \
     -d '{"name": "Allgemein", "permissions": [{"name": "MUSTER\\Domain Users", "access": "change"}]}'
   ```

Daten: Die Freigaben liegen im Datenordner (`/srv/pk95/files` auf dem Host), Einstellungen und Maschinenkonto in den
drei Volumes. Die Rechte prüft allein Samba über NT-ACLs in den `user.NTACL`-Attributen: Den Datenordner nur
PK95 File überlassen, wer direkt darin arbeitet, umgeht die Rechte.

Update: `docker compose pull && docker compose up -d`.

Sicherung: `docker compose stop`, dann die drei Volumes und den Datenordner mit Attributen und Hardlinks sichern
(z. B. `tar --xattrs` oder `rsync -aHAX`), danach `docker compose start`. Eine Sicherung des Maschinenkontos, die
älter als sieben Tage ist, braucht nach dem Zurückspielen einen neuen Beitritt (`POST /api/join`).

## Eigenständig mit Oberfläche

Ab Version 1.2.0 bringt PK95 File eine eigene Weboberfläche mit, seit 1.8.0 im PK95 Design wie PK95 Core: dieselben
Seiten *Dateiserver*, *Freigaben* und *Sitzungen*, mit Einrichtung, Rechten, Papierkorb, Vorgängerversionen und
Kontingent, hell und dunkel, auch auf dem Handy.
Sie ist **nur aktiv, wenn ein Passwort gesetzt ist**; ohne die Variablen bleibt alles wie oben (unter Core setzt sie
niemand).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/ui-server-dark.png">
  <img alt="PK95 File: eigene Weboberfläche, Seite Dateiserver" src="docs/screenshots/ui-server-light.png">
</picture>

```bash
docker run -d --name pk95-file --restart unless-stopped --network host --cap-add NET_ADMIN --cap-add NET_RAW \
  -e PK95_UI_USER=admin -e PK95_UI_PASSWORD='ein-langes-passwort' \
  -e PK95_UI_URL=https://files.example.com -e TZ=Europe/Berlin \
  -v file_samba:/var/lib/samba -v file_config:/etc/samba -v file_data:/var/lib/pk95file \
  -v /srv/pk95/files:/srv/files \
  ghcr.io/philippkuhlmann/pk95-file:1.8.0
```

Oder in der `compose.yaml` von oben unter `environment:` ergänzen:

```yaml
      PK95_UI_USER: admin
      PK95_UI_PASSWORD: ein-langes-passwort        # oder PK95_UI_PASSWORD_HASH (bcrypt)
      PK95_UI_URL: https://files.example.com     # für Passkeys: die HTTPS-Adresse der Oberfläche
```

Dann `http://<Host>:8445/` öffnen und anmelden. Die Seite *Dateiserver* führt durch die Einrichtung: Domäne,
Domänencontroller, Adresse und Beitritt, mit den Beitrittsdaten von PK95 AD oder einem Admin-Kennwort.
Gruppen trägst du in den Freigaben als `DOMÄNE\Gruppe` ein.

- Statt des Passworts im Klartext geht ein bcrypt-Hash:
  `python3 -c 'import bcrypt; print(bcrypt.hashpw(b"ein-langes-passwort", bcrypt.gensalt()).decode())'`
  (in Compose jedes `$` als `$$` schreiben).
- **Passkeys** (ab 1.3.0): Mit `PK95_UI_URL`, der HTTPS-Adresse, unter der die Oberfläche erreichbar ist (z. B.
  hinter einem Reverse Proxy), bietet die Anmeldung „Mit Passkey anmelden“. Passkeys legst du im Benutzermenü unter
  **Passkeys** an und entfernst sie dort; dafür fragt die Seite das Passwort ab, wenn die letzte Anmeldung mit Passwort
  länger als 15 Minuten her ist. Ohne `PK95_UI_URL` oder über reines HTTP gibt es keine Passkeys. Gespeichert werden
  sie im Datenvolume (`passkeys.json`).
- **Angemeldet bleiben** hält die Anmeldung 30 Tage, auch über Neustarts und Updates des Containers (im Datenvolume,
  `sessions.json`, nur der SHA-256-Hash des Cookies). Ohne Häkchen endet sie mit dem Browser oder dem Neustart. Ein
  neues Passwort beendet alle gemerkten Anmeldungen.
- Die Sitzung ist ein Cookie (`HttpOnly`, `SameSite=Strict`), jede Änderung braucht das CSRF-Token der Sitzung. Nach
  fünf Fehlversuchen in zehn Minuten sperrt die Anmeldung diese Adresse für den Rest der zehn Minuten. Hinter einem
  Reverse Proxy `PK95_TRUSTED_PROXIES` setzen, sonst gilt die Sperre für alle Besucher zusammen.
- Die Oberfläche läuft auf Port 8445 ohne TLS. Aus dem Netz nur hinter einem Reverse Proxy mit HTTPS erreichbar
  machen; sendet er `X-Forwarded-Proto: https`, bekommt das Cookie zusätzlich `Secure`.
- Der API-Token (`PK95FILE_TOKEN`) funktioniert daneben weiter und kommt nie in den Browser.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/ui-login-dark.png">
  <img alt="PK95 File: Anmeldung mit „Angemeldet bleiben“" src="docs/screenshots/ui-login-light.png">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/ui-account-dark.png">
  <img alt="PK95 File: Seite Passkeys im Benutzermenü" src="docs/screenshots/ui-account-light.png">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/ui-shares-dark.png">
  <img alt="PK95 File: eigene Weboberfläche, Seite Freigaben" src="docs/screenshots/ui-shares-light.png">
</picture>

## Demo

Mit `PK95_DEMO=1` läuft PK95 File als Demo mit den Beispieldaten der Muster GmbH: sechs Freigaben mit Rechten,
Kontingenten, Vorgängerversionen und Papierkorb, dazu Sitzungen und offene Dateien. Es gibt kein Samba, keinen
Domänenbeitritt und keine Verbindung nach außen. Gedacht für die Demo auf der PK95-Webseite und für Screenshots.

```bash
docker run --rm -p 8445:8445 -e PK95_DEMO=1 ghcr.io/philippkuhlmann/pk95-file:1.8.0
```

Dann `http://localhost:8445/` öffnen und mit Benutzer `demo`, Passwort `pk95-demo-2026` anmelden.

- **Nichts ist echt.** Samba, winbind, die Serveradresse, die NT-Rechte, rsync und der Plattenplatz sind in der App
  nachgebildet.
- **Nur lesen.** Alles lässt sich ansehen, Formulare lassen sich öffnen und ausfüllen. Speichern, Anlegen, Löschen und
  jede andere Änderung lehnt die App mit „In der Demo nicht möglich.“ ab (403), auch über die API. Erlaubt sind nur
  Anmelden, Abmelden und die Passwortbestätigung.
- **Bei jedem Start frisch**, in einem temporären Verzeichnis, nie in den Volumes. Ein Neustart setzt alles zurück.
- Auch Passkeys sind gesperrt (die Liste bleibt leer). Die Anmeldesperre nach Fehlversuchen bleibt an.
- Kein `--network host`, kein `NET_ADMIN` und keine Volumes nötig. Unter PK95 Core wirkt `PK95_DEMO` nicht.

## Konfiguration

| Variable | Standard | Bedeutung |
|---|---|---|
| `PK95FILE_TOKEN` | – | Bearer-Token der API ohne Core, mindestens 32 Zeichen |
| `PK95_UI_PASSWORD` | – | schaltet die eigene Weboberfläche ein: Passwort der Anmeldung |
| `PK95_UI_PASSWORD_HASH` | – | statt `PK95_UI_PASSWORD`: bcrypt-Hash des Passworts |
| `PK95_UI_USER` | `admin` | Benutzername der Anmeldung |
| `PK95_UI_URL` | – | HTTPS-Adresse der Oberfläche, z. B. `https://files.example.com`; nötig für Passkeys |
| `PK95_TRUSTED_PROXIES` | – | Reverse Proxys vor der Oberfläche, deren `X-Forwarded-For` als Besucheradresse für die Anmeldesperre gilt: IPs oder CIDRs mit Komma, z. B. `192.0.2.10`. Ohne Wert wird der Header ignoriert |
| `PK95_DEMO` | – | `1`: Demo mit Beispieldaten, nur lesen, ohne Samba und ohne Verbindung nach außen (siehe [Demo](#demo)) |
| `PK95FILE_DEFAULT_IP` | – | Adresse, die die Einrichtung vorschlägt; ohne Wert sucht die App eine freie Adresse nach der des Hosts |
| `PK95FILE_LISTEN` | `0.0.0.0:8445` | Adresse und Port der API |
| `PK95FILE_DATA_ROOT` | `/srv/files` | Datenordner im Container |
| `PK95FILE_DATA_DIR` | `/var/lib/pk95file` | Einstellungen und Zustand im Container |
| `PK95FILE_MAINTENANCE_TIME` | `03:30` | tägliches Leeren der Papierkörbe (Ortszeit) |
| `TZ` | – | Zeitzone, z. B. `Europe/Berlin` |

Unter Core setzt Core diese Werte selbst und dazu `PK95_CORE_MODE`, `PK95_CORE_URL` und `PK95_CORE_TOKEN`.
Weitere Einstellungen (Abstand der Belegungsprüfung, Warnschwellen, SMB-Verschlüsselung, macOS-Unterstützung)
stehen in der App: `PUT /api/settings`.

## Entwicklung

Die App ist Python 3 (Standardbibliothek) mit den Samba-Python-Bindings aus Debian; das Image baut auf Debian trixie
mit Samba 4.22.

```bash
python3 -m pyflakes pk95file tests
python3 -m unittest discover -s tests -t .
docker build -t pk95-file:dev .
```

Die Unit-Tests laufen ohne Samba. Der Ende-zu-Ende-Test `tests/integration/run.py` läuft in GitHub Actions: Er
startet PK95 AD, tritt der Domäne bei und prüft Rechte, Papierkorb, Vorgängerversionen, Kontingente und Sitzungen
mit echten SMB-Clients, unter den Grenzen eines unprivilegierten LXC (Docker mit `userns-remap`).

- API: [docs/api.md](docs/api.md)
- Aufbau, Netz, Rechte, Speicher und Entscheidungen: [docs/design.md](docs/design.md)

## Lizenz

PK95 File ist freie Software unter der [GNU Affero General Public License, Version 3](LICENSE)
(AGPL-3.0-only), Copyright © 2026 Philipp Kuhlmann. Du darfst es nutzen, ändern und weitergeben. Gibst du es weiter
oder bietest du eine geänderte Version über ein Netzwerk an, gehört der Quellcode unter derselben Lizenz dazu.
Mitgelieferte Bibliotheken, Schriften und Daten behalten ihre eigenen Lizenzen.
