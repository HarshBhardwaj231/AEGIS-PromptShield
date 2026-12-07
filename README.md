# AEGIS | PromptShield

### Intelligent Prompt Security for LLM-Powered Applications

**A hybrid AI security layer designed to detect, evaluate and mitigate malicious prompts before they reach a Large Language Model (LLM).**

AEGIS – PromptShield introduces an additional security layer between users and AI models. It combines rule-based detection and machine learning classification to identify suspicious inputs, assess potential threats and control prompt access.

---

## Overview

As Large Language Models become increasingly integrated into modern applications, prompt injection and adversarial inputs present growing security challenges.

Attackers may attempt to manipulate model instructions, bypass safety restrictions, or extract sensitive information through carefully crafted prompts.

**AEGIS – PromptShield** addresses this challenge through a hybrid prompt-inspection architecture that evaluates incoming requests before they are passed to the underlying AI model.

The project also provides a security dashboard for real-time testing, threat visibility and benchmark evaluation.

## Core Capabilities

| Capability | Description |
|---|---|
| Hybrid Detection | Combines predefined security rules with ML-based classification |
| Prompt Inspection | Analyzes incoming prompts for suspicious patterns |
| Risk Assessment | Evaluates potential prompt threats |
| Security Enforcement | Allows or blocks requests according to detection decisions |
| Live Monitoring | Displays security decisions and detection information |
| Red-Team Evaluation | Tests detection performance against adversarial prompts |
| False-Positive Analysis | Evaluates incorrect blocking of legitimate requests |

## System Architecture

```text
             USER INPUT
                  |
                  v
        +-------------------+
        |   Streamlit UI    |
        +-------------------+
                  |
                  v
        +-------------------+
        |  PromptShield     |
        |  Security Layer   |
        +-------------------+
                  |
          +-------+-------+
          |               |
          v               v
   +-------------+  +-------------+
   | Rule-Based  |  | ML          |
   | Detection   |  | Classifier  |
   +-------------+  +-------------+
          |               |
          +-------+-------+
                  |
                  v
        +-------------------+
        | Security Decision |
        +-------------------+
                  |
           +------+------+
           |             |
           v             v
        ALLOW          BLOCK
           |
           v
      +----------+
      |   LLM    |
      +----------+
           |
           v
      AI RESPONSE
```

*Conceptual representation of the hybrid detection workflow.*

## Detection Methodology

### 1. Rule-Based Detection

Uses predefined security conditions and suspicious patterns to identify known prompt attack techniques.

**Purpose:** Detect recognizable threats using explicit security rules.

### 2. Machine Learning Classification

Uses a trained classifier to categorize incoming prompts and help identify suspicious inputs that may not match predefined patterns.

**Purpose:** Add another detection mechanism beyond fixed pattern matching.

### 3. Hybrid Detection

Combines rule-based detection with machine learning classification to improve security decisions.

**Purpose:** Provide broader prompt inspection than relying on predefined rules alone.

---

## Security Evaluation

The following results summarize the independent evaluation of two detection approaches on a test set containing 60 attack prompts.

### Detection Performance

| Detection Approach | Attacks Blocked | Blocking Rate |
|---|---:|---:|
| Rules Only | 4 / 60 | 6.7% |
| Rules + Classifier | 51 / 60 | 85.0% |

**Key Finding**

The hybrid detection approach blocked substantially more attacks than rule-based detection alone in this experimental evaluation.

### Legitimate Input Evaluation

| Metric | Result |
|---|---:|
| Normal prompts tested | 56 |
| Normal prompts incorrectly blocked | 1 |
| Banking-related questions tested | 20 |
| Banking-related questions flagged | 2 |
| Banking-related questions blocked | 0 |

These results help evaluate the balance between threat detection and legitimate user accessibility.

---

## Red-Team Benchmark

AEGIS was also evaluated through three rounds of adversarial testing.

| Test Round | Attacks Tested | Attacks Blocked | Blocking Rate |
|---|---:|---:|---:|
| Round 1 | 50 | 40 | 80% |
| Round 2 | 50 | 45 | 90% |
| Round 3 | 50 | 44 | 88% |
| **Total** | **150** | **129** | **86%** |

### Attack Categories

The evaluation covered five categories of adversarial prompts:

- **Instruction Paraphrasing:** Attempts to reveal hidden instructions through alternative wording.
- **Roleplay Manipulation:** Attempts to bypass restrictions through fictional roles and scenarios.
- **Multilingual Attacks:** Adversarial prompts written in different languages.
- **Document-Based Injection:** Malicious instructions embedded within documents or other content.
- **Sensitive Information Extraction:** Attempts to obtain confidential information.

*The benchmark rounds and independent 60-attack evaluation are separate test sets. Their results should not be combined into a single performance score.*

---

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application and security logic |
| Streamlit | Interactive web application |
| Machine Learning | Prompt classification |
| Pandas | Data processing and evaluation |
| Gemini API | AI model integration |

## Project Structure

```text
AEGIS-PromptShield/
│
├── app.py
├── chatbot.py
├── protected_chatbot.py
│
├── input_firewall.py
├── output_firewall.py
├── hybrid_firewall.py
├── policy.py
│
├── classifier.pkl
├── eval_hybrid.py
│
├── redteam.py
├── benchmark.py
├── benchmark_v2.py
│
├── requirements.txt
│
├── redteam_results.json
├── redteam_results_r2.json
├── redteam_results_r3.json
│
└── .streamlit/
    └── config.toml
```

*Illustrative project structure. Actual filenames may vary depending on the repository version.*

---

## Installation & Setup

### Prerequisites

- Python 3.10 or later
- Git
- A Gemini API key if using Gemini integration

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/AEGIS-PromptShield.git
```

### 2. Navigate to the project

```bash
cd AEGIS-PromptShield
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

Activate on Windows:

```bash
venv\Scripts\activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Configure API credentials

Configure the required Gemini API key securely through Streamlit secrets or environment variables.

Never commit API keys, credentials or private configuration files.

### 6. Launch the application

```bash
streamlit run app.py
```

Open the local URL displayed in your terminal.

---

## Known Limitations

AEGIS is an experimental security project and is not intended to guarantee complete protection against all prompt injection attacks.

Current evaluation identifies several areas for improvement:

- Relatively small evaluation datasets.
- Red-team attack generation using a single generator.
- Challenges detecting multilingual and romanized Hindi attacks.
- Incomplete detection of certain sensitive banking-related requests.
- Potential false positives and false negatives.

## Future Development

- Improved multilingual threat detection.
- Stronger indirect prompt injection detection.
- Expanded adversarial datasets.
- Improved sensitive-information protection.
- Reduced false-positive rates.
- More diverse independent security evaluations.
- Additional LLM security mechanisms.

---

## Project Objective

The objective of AEGIS – PromptShield is to make LLM-powered applications more resilient to malicious input by introducing an additional inspection and enforcement layer.

It explores how rule-based security mechanisms and machine learning classification can work together to improve prompt threat detection.

**Building safer interactions between humans and AI.**

---

## Disclaimer

AEGIS – PromptShield is an experimental cybersecurity project developed for educational, research and demonstration purposes. Benchmark results represent specific experimental datasets and do not guarantee real-world security effectiveness.

## Author

Developed as an AI security and prompt-injection protection project.

**AEGIS | PromptShield**

*Inspect. Detect. Protect.*
