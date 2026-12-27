# KeyLoggerV2

> [!NOTE]
> **Educational / authorized-testing project.** I built this to learn how keystroke
> capture, hybrid encryption (RSA + AES) and client–server exfiltration actually work,
> as part of studying computer security. It is meant for your own machines or a lab you
> are allowed to test. Do not run it on anyone else's system. You alone are responsible
> for how you use it, and local laws apply.


> [!WARNING]
> **LEGAL DISCLAIMER**: This software is provided for **EDUCATIONAL PURPOSES ONLY**. The author assumes no responsibility for any misuse or damage caused by this program. It is the end user's responsibility to obey all applicable local, state, and federal laws. Do not use this software on systems you do not own or have explicit permission to monitor.

## Overview

**KeyLoggerV2** is a sophisticated Windows-based monitoring agent designed for stealthy activity logging and secure data exfiltration. Built with .NET 6 and utilizing low-level Windows API hooks, it captures detailed user interactions while employing advanced anti-analysis and persistence mechanisms.

## Key Features

### 🕵️‍♂️ Stealth & Persistence
- **Hidden Operation**: Automatically relocates itself to a hidden directory to avoid casual detection.
- **Persistence**: Establishes system persistence to ensure the agent survives reboots.
- **Anti-Analysis**: Includes checks to detect and evade sandboxes and analysis environments.
- **Process Hiding**: Operates as a background process (`conhost` style or similar) to minimize footprint.

### 📝 Comprehensive Logging
- **Keystroke Logging**: Hooks low-level keyboard events to capture every keystroke.
- **Clipboard Monitoring**: Monitors and logs changes to the system clipboard.
- **Active Window Tracking**: Logs the title of the active window to provide context for captured keystrokes.

### 🔒 Secure Exfiltration
- **Hybrid Encryption**: Uses a combination of asymmetric (RSA) and symmetric encryption to secure logs before transmission.
- **Compression**: Compresses data using Gzip to minimize network bandwidth and expedite transfer.
- **TCP Upload**: Exfiltrates logs securely over a direct TCP connection.

## Technical Stack

- **Language**: C# (.NET 6.0)
- **APIs**: Windows API (User32.dll, Kernel32.dll)
- **Networking**: System.Net.Sockets for raw TCP communication
- **Cryptography**: Custom Hybrid Encryption implementation

## Usage

### Prerequisites
- Visual Studio 2022 or compatible C# IDE.
- .NET 6.0 SDK.

### Build & Deploy
1.  **Clone the Repository**:
    ```bash
    git clone https://github.com/AmirMohammedi/WindowsKeyLogger.git
    ```
2.  **Configuration**:
    Open `Program.cs` and configure the listener IP address and port variables (e.g., `ip_enc` and port `5000`) before building. *Note: Ensure you update the public key in `KeyHelper.cs` if rotating keys.*
3.  **Build**:
    Compile the project in **Release** mode for optimal performance and minimal debug artifacts.
    ```bash
    dotnet build -c Release
    ```
4.  **Execution**:
    Run the generated executable on the target machine (for authorized testing environments only).

## Credits

Developed by **Amir Elcharif Mohammedi**.

---

> [!NOTE]
> This project is designed to demonstrate advanced Windows interoperability and security concepts.
