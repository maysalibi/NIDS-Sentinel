# NIDS Sentinel

Outil de détection d'intrusion réseau (NIDS) analysant les paquets et les flux pour distinguer le trafic **Normal**, les **Scans de ports**, les attaques **DoS** et les **Connexions suspectes** (C2 Beaconing, Exfiltration, Exploits), avec comparaison directe **Signatures vs Anomalies**, visualisation temps réel et évaluation en **trafic chiffré TLS**.

## Fonctionnalités clés

- **Analyse paquets & flux** (`nids/pcap_io.py`, `nids/flow_tracker.py`) :
  - Lecteur/écrivain `.pcap` pur Python (Ethernet / IPv4 / TCP / UDP / ICMP).
  - Extraction des métadonnées TLS (`ClientHello` SNI, empreinte JA3, `ApplicationData`).
  - Agrégation bidirectionnelle en flux 5-tuples + fenêtre glissante par hôte (`PPS`, `BPS`, ratio `SYN/ACK`, asymétrie upload/download, variance IAT pour détecter le beaconing, entropie de Shannon, dispersion de ports/IPs).
- **Double moteur de détection** :
  - **Signatures (`nids/signature_engine.py`)** : règles DPI (SQLi, RCE, C2 HTTP, HTTP Flood, bannières de scanners), drapeaux TCP (`XMAS`, `NULL`), seuils volumétriques et IOCs TLS (`SNI`, `JA3`).
  - **Anomalies (`nids/anomaly_engine.py`)** : forêt d'isolement (*Isolation Forest*) non supervisée + profil statistique Z-Score + heuristiques comportementales résilientes au chiffrement.
- **Visualisation temps réel** (`nids/server.py`, `web/`) :
  - Tableau de bord web via *Server-Sent Events* (SSE) sans dépendance externe : chronologie du trafic empilée par classe, score d'anomalie, comparaison Signatures vs Anomalies, injection d'attaques à la demande, inspecteur de flux et analyseur `.pcap`.
- **Benchmark trafic chiffré** (`nids/benchmark.py`) :
  - Compare Précision, Rappel, F1-Score, FPR, débit (`pkt/s`, `Mbps`) et latence (moyenne et p95) entre trafic en clair et trafic chiffré TLS.

## Démarrage rapide

```bash
# 1. Lancer le tableau de bord temps réel (http://127.0.0.1:8080)
python run_nids.py serve --port 8080 --open

# 2. Exécuter le benchmark Trafic en Clair vs Trafic Chiffré (TLS)
python run_nids.py benchmark --rounds 18

# 3. Générer un fichier .pcap d'exemple et l'analyser
python run_nids.py generate-pcap --out sample.pcap --rounds 10
python run_nids.py analyze --pcap sample.pcap

# 4. Lancer la suite de tests unitaires
python -m unittest discover -s tests -v
```
