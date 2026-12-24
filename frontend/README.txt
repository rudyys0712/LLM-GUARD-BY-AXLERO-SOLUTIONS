# LLM-Guard Frontend

A futuristic, interactive security dashboard for **LLM-Guard — Generative AI Prompt Firewall**, developed as part of the Axlero Solutions project.

<badge color="success">Frontend Development Completed</badge>

## Overview

The LLM-Guard frontend development is complete. It provides a modern cybersecurity-themed interface for monitoring AI prompt security, with an interactive dashboard, animated backgrounds, reusable components and security monitoring pages.

## Completed Features

- **Futuristic Dashboard:** Modern dark-themed cybersecurity dashboard.
- **Particle Network Background:** Animated particle effects.
- **Command Center:** Shared frontend state management and dashboard interactions.
- **Sidebar Navigation:** Navigation between dashboard sections.
- **Security Monitoring:** Blocked prompts and security event interfaces.
- **RBAC Status:** Role-based access control status interface.
- **SIEM Logs:** Security log monitoring interface.
- **Sensitivity Controls:** Prompt sensitivity settings interface.
- **API Key Modal:** API key management interface.
- **Responsive UI:** Responsive and modern user interface.
- **Reusable Components:** Organized and reusable React components.

## Tech Stack

- React 19
- Vite 7
- JavaScript (JSX)
- Tailwind CSS
- Framer Motion
- Lucide React
- Recharts

## Project Structure

```text
frontend/
├── src/
│   ├── components/
│   │   ├── ApiKeyModal.jsx
│   │   ├── BlockedPrompts.jsx
│   │   ├── CyberUI.jsx
│   │   ├── ParticleNetwork.jsx
│   │   ├── RBACStatus.jsx
│   │   ├── Sidebar.jsx
│   │   ├── SIEMLogs.jsx
│   │   ├── StatCard.jsx
│   │   ├── Topbar.jsx
│   │   └── SensitivityControl.jsx
│   ├── context/
│   │   └── CommandCenterContext.jsx
│   ├── pages/
│   │   ├── Dashboard.jsx
│   │   ├── Logs.jsx
│   │   └── Settings.jsx
│   ├── styles/
│   │   └── index.css
│   ├── App.jsx
│   └── main.jsx
├── index.html
├── package.json
└── vite.config.js
```

## Installation & Setup

### Prerequisites
- Node.js
- npm

### 1. Navigate to the frontend directory

```bash
cd frontend
```

### 2. Install dependencies

```bash
npm install
```

### 3. Start the development server

```bash
npm run dev
```

Open the local URL displayed in the terminal, usually:

```text
http://localhost:5173
```

### 4. Production Build

```bash
npm run build
```

### 5. Preview Production Build

```bash
npm run preview
```

## Testing & Completion Status

- Frontend dependencies installed.
- Required UI components integrated.
- Missing dependencies resolved.
- Production build executed successfully.
- Build completed successfully in approximately 11 seconds.
- Frontend README documentation completed.

**Frontend Development Status: COMPLETED**

## Project Information

**Project:** LLM-Guard — Generative AI Prompt Firewall

**Organization:** Axlero Solutions

**Module:** Frontend Development

**Status:** Completed

