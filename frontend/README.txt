# LLM-Guard Frontend

A futuristic, interactive security dashboard for **LLM-Guard — Generative AI Prompt Firewall**, developed as part of the Axlero Solutions project.

## Overview

The LLM-Guard frontend provides a centralized interface for monitoring and managing AI prompt security. It features a modern cyber-themed design with animated backgrounds, interactive dashboard components, and security monitoring interfaces.

## Features

- **Futuristic Dashboard:** Modern dark interface with a cyber-security inspired visual design.
- **Particle Network Background:** Animated particle effects for a dynamic experience.
- **Command Center:** Centralized frontend state and dashboard interactions.
- **Sidebar Navigation:** Easy navigation between dashboard sections.
- **Security Monitoring:** Interfaces for viewing blocked prompts and security events.
- **RBAC Status:** Displays role-based access control information.
- **SIEM Logs:** Interface for monitoring security logs.
- **Sensitivity Controls:** UI for managing prompt sensitivity settings.
- **API Key Modal:** Interface for API key-related interactions.
- **Responsive UI:** Designed for a clean experience across different screen sizes.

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

### 4. Create a production build

```bash
npm run build
```

### 5. Preview the production build

```bash
npm run preview
```

## Development Notes

- The frontend is built using React and Vite.
- Reusable UI components are organized inside `src/components`.
- Shared dashboard state is managed through `CommandCenterContext`.
- Styling and visual effects are maintained within the frontend source.
- Backend/API connectivity should be configured according to the project's backend API implementation.

## Project

**LLM-Guard — Generative AI Prompt Firewall**

Developed under the **Axlero Solutions** project.

