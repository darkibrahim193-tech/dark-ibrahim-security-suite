<div align="center">

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="400">

# DARK PROMPT STUDIO v4.0.4

**Cyber Security Expert & Bug Hunter**

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-4.0.4-orange)
![Role](https://img.shields.io/badge/Cyber%20Security%20Expert%20%26%20Bug%20Hunter-red)
[![GitHub](https://img.shields.io/badge/GitHub-darkibrahim193--tech-black?logo=github)](https://github.com/darkibrahim193-tech)

```
Developer : DARK IBRAHIM
Title     : Cyber Security Expert & Bug Hunter
GitHub    : https://github.com/darkibrahim193-tech
```

</div>

A lightweight, zero-dependency **Prompt-to-Code & GitHub ZIP Generator** designed for **Kali Linux, Kali NetHunter** and Linux terminals.
Enter a project prompt, and it automatically creates a complete GitHub-ready folder + `.zip` archive containing source code, `README.md`, `install.sh`, `run.sh`, and `.gitignore` — branded with **DARK IBRAHIM**.

## Features

- Custom **DARK IBRAHIM** ASCII Banner & Author Signature
- Generates both **Python CLI Tools** and **Dark-Themed Web Apps** (`index.html`, `style.css`, `app.js`)
- Auto-generates `README.md`, `install.sh`, `run.sh`, and `.gitignore`
- Automatically packages the output into a ready-to-upload `.zip` file
- Works 100% offline with Python 3 standard library (no root or pip packages needed)

## Requirements

- Python 3.8 or newer. No third-party packages — the standard library only.

## Installation

```bash
git clone https://github.com/darkibrahim193-tech/dark_prompt_studio.git
cd dark_prompt_studio
chmod +x install.sh run.sh
./install.sh
```

## Usage

```bash
# Generate a project from a prompt
bash run.sh "create a dark theme network dashboard"

# Or run in interactive mode
python3 dark_prompt_studio.py
```

The tool asks for a project prompt, then creates a GitHub-ready folder under `output_projects/` plus a `.zip` archive of the same project. Web prompts (html, css, web, dashboard, todo, landing, site, page) generate a dark-themed web app; other prompts generate a Python CLI tool.

## Example output

```
[+] GitHub Project Bundle Ready!
    Folder : output_projects/dark-theme-network-dashboard
    ZIP    : output_projects/dark-theme-network-dashboard.zip

[*] Generated Files:
    - README.md
    - app.js
    - index.html
    - install.sh
    - run.sh
    - style.css
    - .gitignore
```

## Project layout

```
dark_prompt_studio/
├── dark_prompt_studio.py   # CLI entry point, banner, project generator
├── logo.jpg                # DARK IBRAHIM banner / logo
├── install.sh              # setup & permission helper
├── run.sh                  # quick launcher script
├── LICENSE
└── README.md
```

## License and disclaimer

This tool is released under the [MIT License](LICENSE).

This tool is strictly for educational purposes and authorized penetration testing only. DARK IBRAHIM is not responsible for any misuse.

---

<div align="center">

Made by **DARK IBRAHIM** - Cyber Security Expert & Bug Hunter - [GitHub](https://github.com/darkibrahim193-tech)

</div>
