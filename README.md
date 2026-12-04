# SPHY Harpia Firewall Eldur — 12-Qubit Bare-Metal Phase-Control & Tunneling Audit

**Repository:** `https://github.com/deywe/sphy_harpia_firewall_eldur`  
**Author:** **Deywe Okabe** — **Harpia Quantum DeepTech** & **Black Swan Research**

---

## Overview

**SPHY Harpia Firewall Eldur** is a deterministic **quantum-symbiotic phase-control firewall** executed in **bare-metal C99** across a coupled **$N = 12$ qubit lattice**, paired with a passive (**"dumb"**) **SHA-512 cryptographic validator & Three.js WebGL visualizer**.

Instead of passively blocking adversarial traffic, the *Eldur* architecture harvests the attacker's own injected noise as a phase-rotation trigger to evade tracking. When hostile probes persist beyond the critical threshold, the firewall triggers **topological state tunneling**, shifting its signature out of the observable layer and becoming **invisible to the local metric** while maintaining cycle-accurate `RDTSC` telemetry and chained `SHA-512` proofs.

---

## Repository Structure

* `dataset_firewall_sphy_baremetal.csv` — Auditable bare-metal telemetry dataset (1,200 frames) containing `timestamp_ns`, `rdtsc_cycles`, individual 12-qubit phase vectors (`qubit_phases`), tunneling states (`tunelado`), physical field analyzers, and per-frame chained `SHA-512` hashes.
* `viewer_firewall_webgl_v2.py` — Standalone passive telemetry validator and 3D WebGL visualizer (Three.js + `OrbitControls` + `UnrealBloomPass`). Audits the entire `SHA-512` chain on load and renders the 12 orbiting qubits, phase wave, firewall barrier, and real-time analyzer curves without exposing proprietary core equations.
* `docs/` — Technical documentation and LaTeX report (`sphy_harpia_firewall_eldur.tex` / PDF) formalizing the bare-metal execution, attack/evasion/tunneling dynamics, and IP-protected mathematical formulation.

---

## Generic Mathematical Formalism (IP-Protected)

To preserve scientific clarity and independent auditability while protecting proprietary coupling constants, non-linear transfer weights, and internal phase kernels, the system is expressed in canonical generic operators:

### 1. Adversary-Noise-Driven Evasive Phase Rotation
Let $\boldsymbol{\Theta}(k) = [\theta_0(k), \dots, \theta_{11}(k)]^\top$ be the phase vector of the $12$ qubits at frame $k$, and $\xi_{\text{inv}}(k)$ be the perturbation injected by the adversary. In the active regime ($\tau_k = 0$), incident noise drives an angular phase shift across the lattice:

$$\theta_q(k+1) = \Bigl(\theta_q(k) + \Omega_0(q) + \mathcal{K}_{\text{SPHY}}\bigl(\xi_{\text{inv}}(k),\, I(k),\, q\bigr)\Bigr) \bmod 2\pi$$

where $\Omega_0(q)$ is the natural harmonic advance of qubit $q$ and $\mathcal{K}_{\text{SPHY}}(\cdot)$ denotes the generic phase-evasion operator.

### 2. Topological Tunneling & Local-Metric Cloaking
When persistent attack probes $N_{\text{atk}}(k)$ reach the threshold $N_{\text{lim}}$ or accumulated instability $I(k)$ exceeds $I_{\text{crit}}$, the tunneling indicator $\tau_k \in \{0, 1\}$ activates:

$$\tau_k = \mathbb{I}\Bigl(N_{\text{atk}}(k) \ge N_{\text{lim}} \;\lor\; I(k) > I_{\text{crit}}\Bigr)$$

The observable field projected onto the receiver's local sensor $\Psi_{\text{local}}(x, k)$ becomes:

$$\Psi_{\text{local}}(x, k) = (1 - \tau_k) \cdot \mathcal{M}\bigl(\boldsymbol{\Theta}(k)\bigr)\sum_{m=1}^{2} c_m \sin\!\left(\frac{m\pi x}{L}\right)\cos\!\bigl(\omega_m t_k + \alpha\,\Phi(k)\bigr)$$

When $\tau_k = 1$, $\Psi_{\text{local}}(x, k) \equiv 0$, nullifying local energy/entropy signatures (`noether_charge`, `amplitude_A`, `von_neumann_s`, `phase_decoherence`, `action_density` $\to 0$, and `bell_chsh` $\to 2.000$) so adversarial packets collide with empty coordinates.

### 3. Chained SHA-512 Audit Protocol
Every frame $k$ is cryptographically sealed starting from seed $H_{-1} = \text{"0"}^{128}$:

$$H_k = \mathrm{SHA\text{-}512}\Bigl(H_{k-1} \,\|\, k \,\|\, \Delta C_k \,\|\, N_q \,\|\, t_k \,\|\, \Phi_k \,\|\, I_k \,\|\, \tau_k \,\|\, A_k \,\|\, Q_{\text{N},k} \,\|\, \mathcal{B}_k \,\|\, S_{\text{vN},k}\Bigr)$$

where $\Delta C_k$ is the hardware `RDTSC` cycle count and $N_q = 12$.

---

## Requirements

### Python Validator & WebGL Visualizer
* **Python:** `3.9+` (uses only standard library modules: `csv`, `hashlib`, `http.server`, `json`, `os`, `socketserver`, `sys`, `threading`, `webbrowser` — **zero external `pip` dependencies required**).
* **Browser:** Modern WebGL-enabled browser (Three.js r128, `OrbitControls`, and `UnrealBloomPass` load via CDN).

### Optional: Compiling the Bare-Metal C99 Kernel
* **Compiler:** `gcc` or `clang` with C99 support (`gcc -std=c99 -O3 sphy_firewall_baremetal_v2.c -lm -o sphy_firewall_baremetal_v2`)
* **Hardware:** `x86_64` / `x86` for native `RDTSC` instruction sampling (with POSIX monotonic fallback).

---

## Quick Start

Run the standalone SHA-512 auditor and 12-qubit WebGL visualizer directly against the dataset:

```bash
python3 viewer_firewall_webgl_v2.py dataset_firewall_sphy_baremetal.csv
```

The script will automatically audit the full `SHA-512` hash chain, generate the interactive WebGL view, and open it in your default browser.

---

## Author & Affiliations

**Deywe Okabe**  
**Harpia Quantum DeepTech**  
**Black Swan Research**
