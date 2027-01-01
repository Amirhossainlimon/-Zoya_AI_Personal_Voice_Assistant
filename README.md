# 🤖 Zoya AI — Your Voice-First Personal AI Assistant

<div align="center">

<img src="Zoya AI Neon Voice Assistant Avatar.png" width="160" alt="Zoya AI Logo" />

### Your Voice. Your Assistant. Your Intelligent Companion.

<img src="https://readme-typing-svg.herokuapp.com?font=Fira+Code&weight=600&size=20&duration=2500&pause=1000&color=A78BFA&center=true&vCenter=true&width=700&lines=More+Than+a+Voice+Assistant;Powered+by+Gemini+Live;Smart+Windows+Automation;Speak+Naturally.+Get+Things+Done." alt="Zoya AI typing animation" />

**A voice-first AI assistant designed to make human-computer interaction more natural, intelligent, and effortless.**

<br/>

![Project](https://img.shields.io/badge/Project-Zoya%20AI-8B5CF6?style=for-the-badge)
![Python](https://img.shields.io/badge/Python-FastAPI-3776AB?style=for-the-badge&logo=python&logoColor=white)
![AI](https://img.shields.io/badge/AI-Gemini%20Live-4285F4?style=for-the-badge&logo=google)
![Platform](https://img.shields.io/badge/Platform-Windows-0078D4?style=for-the-badge&logo=windows)

</div>

---

## 🌌 About Zoya

**Zoya AI** is a personal, voice-first AI assistant that aims to transform how users interact with their computers.

Instead of relying on traditional text-based conversations, Zoya focuses on natural voice interaction, real-time AI responses, and practical desktop automation.

Powered by Google's Gemini Live technology and a custom Python-based Windows Bridge, Zoya connects conversational AI with real-world computer operations.

The goal is simple:

**Talk to your computer naturally. Let Zoya handle the rest.**

---

## ✨ Core Features

### 🎙️ Real-Time Voice Interaction

- Voice-first conversational experience.
- Real-time audio interaction using Gemini Live.
- Microphone input and audio response.
- Designed for natural, low-latency conversations.
- Minimal visible transcript interface.

### 🌍 Multilingual Communication

Designed to support natural communication in:

- English
- Bangla
- Banglish
- Hindi

### 🖥️ Windows PC Automation

Zoya can interact with your Windows computer through its custom Windows Bridge.

Implemented capabilities include:

- Open installed applications.
- Close selected applications.
- Open websites.
- Search the web on request.
- Close browser tabs.
- Open VS Code and File Explorer.
- Create files.
- Delete files.
- Open files and folders.
- Capture screenshots.
- Lock Windows.
- Restart or shut down the computer.

### 💜 Interactive User Interface

- Modern dark interface.
- Violet and purple visual theme.
- Animated AI avatar / orb concept.
- Listening and speaking visual states.
- Audio-reactive interface concept.
- Voice-focused interaction without a traditional text chat box.

---

## 🧠 System Architecture

<div align="center">

```mermaid
flowchart TD
    A["🎙️ User Voice Input"] --> B["Zoya Voice Interface"]
    B --> C["Gemini Live API"]
    C --> D["AI Response & Intent"]
    D --> E["Zoya Tool / Command Layer"]
    E --> F["Python Windows Bridge"]
    F --> G["Windows 11"]
    G --> H["Apps, Files & System Actions"]
    H --> I["Voice Feedback"]
    I --> B
```

</div>

### How It Works

1. The user speaks to Zoya.
2. The voice interface captures audio.
3. Gemini Live processes the conversation and generates a response.
4. When a computer action is required, Zoya uses its command/tool integration.
5. The Windows Bridge receives the permitted operation.
6. The bridge performs the corresponding Windows action.
7. Zoya provides feedback to the user.

---

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Google Gemini Live | Real-time AI conversation |
| `@google/genai` | Gemini integration |
| Python | Windows automation |
| FastAPI | Local Windows Bridge |
| Uvicorn | API server |
| Pydantic | Request validation |
| psutil | System process information |
| PCM Audio | Real-time audio processing |

---

## 🔊 Audio Configuration

Zoya's current audio configuration:

| Component | Configuration |
|---|---|
| Input Format | PCM16 |
| Input Sample Rate | 16 kHz |
| Output Sample Rate | 24 kHz |
| AI Model | `gemini-3.1-flash-live-preview` |
| Interaction | Real-time voice |

---

## 🖥️ Windows Bridge

The Zoya Windows Bridge is a custom Python-based local service that connects the AI assistant with Windows system operations.

### Bridge Configuration

```text
Host: 127.0.0.1
Port: 8000
Framework: FastAPI
```

### Available API Endpoints

| Endpoint | Purpose |
|---|---|
| `/health` | Check bridge health |
| `/catalog` | Retrieve available application catalog |
| `/apps/open` | Open applications |
| `/apps/close` | Close applications |
| `/open` | Open supported resources |
| `/files/open-folder` | Open folders |
| `/files/open-file` | Open files |
| `/files/create` | Create files |
| `/system/screenshot` | Capture screenshots |
| `/system/volume` | Manage system volume |
| `/system/info` | Retrieve system information |
| `/system/utility` | Perform supported system utilities |

### API Documentation

When the bridge is running, visit:

- **Health Check:** `http://127.0.0.1:8000/health`
- **Swagger UI:** `http://127.0.0.1:8000/docs`

---

## ⚙️ Installation & Setup

### Prerequisites

Before setting up Zoya, make sure you have:

- Windows 10 / Windows 11
- Python installed
- Node.js and npm (if required by your frontend)
- Google AI Studio API Key
- Microphone and speaker/headphones
- Git

### 1. Clone the Repository

```bash
git clone YOUR_ZOYA_REPOSITORY_URL
```

```bash
cd YOUR_ZOYA_PROJECT_DIRECTORY
```

### 2. Configure Gemini API

Create an API key through Google AI Studio.

Configure the key using your project's environment variable setup.

Example:

```env
GEMINI_API_KEY=your_gemini_api_key
```

**Important:** Never commit API keys or secret credentials to GitHub.

For production applications, use a secure backend or an appropriate temporary-credential mechanism instead of exposing a permanent API key in frontend code.

### 3. Setup Windows Bridge

Navigate to the Windows Bridge project directory.

```powershell
cd path\to\windows-bridge
```

Activate the virtual environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies if a `requirements.txt` file is available:

```powershell
pip install -r requirements.txt
```

Start the FastAPI server using the project's configured entry point.

Example:

```powershell
uvicorn main:app --host 127.0.0.1 --port 8000
```

> Adjust the module name if your FastAPI application uses a different entry point. If you already have a startup batch file, use that instead.

### 4. Verify the Bridge

Open your browser:

```text
http://127.0.0.1:8000/health
```

Swagger documentation:

```text
http://127.0.0.1:8000/docs
```

### 5. Launch Zoya

Start the frontend using the startup instructions provided by your frontend project.

Allow microphone access, connect the Windows Bridge, and start interacting with Zoya.

---

## 🔐 Security & Privacy

Zoya interacts with the local computer, so security is an important part of the architecture.

Recommended security practices:

- Keep API keys outside source code.
- Restrict the Windows Bridge to trusted local connections.
- Validate every incoming command.
- Never execute arbitrary shell commands directly from AI-generated text.
- Use an allowlist for supported applications and operations.
- Require confirmation for sensitive operations.
- Protect file deletion, shutdown, and restart operations.
- Avoid exposing the local bridge directly to the public internet.

---

## 🚀 Future Roadmap

Zoya is an evolving project. The following capabilities are planned for future development.

### 🧠 Advanced AI Intelligence

- [ ] Persistent personal memory.
- [ ] Context-aware conversations.
- [ ] Personalized AI personality.
- [ ] Advanced intent recognition.
- [ ] Long-term conversation context.

### 🎧 Advanced Voice Experience

- [ ] Customizable AI voices.
- [ ] Improved voice activity detection.
- [ ] Wake-word activation.
- [ ] Faster response generation.
- [ ] Advanced interruption handling.

### 🖥️ Advanced Desktop Automation

- [ ] Advanced keyboard and mouse automation.
- [ ] Multi-application workflows.
- [ ] Smart file organization.
- [ ] Browser workflow automation.
- [ ] System monitoring and diagnostics.
- [ ] Advanced application management.

### 🌐 AI Agent Ecosystem

- [ ] External tool integrations.
- [ ] MCP server integration.
- [ ] Multi-step autonomous workflows.
- [ ] Specialized AI agents.
- [ ] Knowledge base and document understanding.

### 🔔 Personal Productivity

- [ ] Reminders and scheduling.
- [ ] Smart timers and focus sessions.
- [ ] Daily task management.
- [ ] Calendar integration.
- [ ] Personalized productivity insights.

---

## 📸 Project Preview

Add screenshots or demo GIFs here as the interface evolves.

<div align="center">

<!-- Replace these placeholders with actual screenshots when available. -->

<img src="assets/zoya-dashboard.png" width="85%" alt="Zoya AI Dashboard Preview" />

<sub>Zoya AI — Main Interface Preview</sub>

</div>

---

## 🎯 Project Vision

Zoya is more than a conventional chatbot.

It is an ongoing attempt to build a personal AI companion that understands natural language, communicates through voice, and helps users interact with their digital environment.

The long-term vision is to create a more intelligent, personalized, and seamless computing experience.

---

## 👨‍💻 Developer

**Amir Hossain Limon**

Computer Science & Engineering Student  
Flutter Developer | Python Developer | Aspiring AI Engineer

<div align="center">

[![GitHub](https://img.shields.io/badge/GitHub-Amirhossainlimon-181717?style=for-the-badge&logo=github)](https://github.com/Amirhossainlimon)

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-0A66C2?style=for-the-badge&logo=linkedin)](https://www.linkedin.com/in/amir-hossain-limon-7a1a01357)

[![Portfolio](https://img.shields.io/badge/Portfolio-Visit-8B5CF6?style=for-the-badge&logo=vercel)](https://amir-hossain-limon-16.vercel.app/)

</div>

---

<div align="center">

### 💜 Meet Zoya. Speak Naturally. Think Smarter.

**Learning • Building • Innovating**

</div>
