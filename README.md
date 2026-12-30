![Eyes of Argus Banner](assets/wow.png)

# Eyes of Argus

**Eyes of Argus** is a Python-based ethical hacking and web reconnaissance CLI tool built by **Daniel Siaw** from **Katashi Securities**

## ✨ Features

* Subdomain discovery
* Forgotten or unpatched admin path crawling
* HTTP security header auditing
* Web directory brute-forcing (using `common.txt`)
* Hash cracking utility (using the Xavi password wordlist)

## 📁 Files in This Repository

* `argus.py` — Main Python script
* `common.txt` — Wordlist for web directory brute-forcing
* Xato -net-password wordlist — Wordlist for hash cracking
* `wow.jpg` — Tool banner & menu preview

## 🚀 How to Run

1. Make sure Python 3 is installed on your computer.
2. Clone this repository:
   ```bash
   git clone https://github.com/siawdaniel077-alt/eyes-of-argus.git
   ```
3. Move into the project folder:
   ```bash
   cd eyes-of-argus
   ```
4. Run the tool:
   ```bash
   python argus.py
   ```
   
## ⚠️ Troubleshooting: Missing Modules

If you run `argus.py` and get a `ModuleNotFoundError` (meaning a required Python module isn't installed), run:

```bash
pip install <module_name> --break-system-packages
```


⚠️ Disclaimer

This tool is created strictly for **educational purposes and authorized security testing only**. Do not run this tool against any website or network without explicit permission.
