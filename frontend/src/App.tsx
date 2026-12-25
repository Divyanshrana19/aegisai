import { useEffect, useState } from 'react';
import {
  Database,
  FileText,
  FlaskConical,
  LayoutDashboard,
  LogOut,
  MessageSquareLock,
  SlidersHorizontal,
} from 'lucide-react';
import { api } from './api/client';
import type { UserInfo } from './api/types';
import { ProtectialLogo } from './components/ProtectialLogo';
import { AuditExplorerPage } from './pages/AuditExplorerPage';
import { CanaryLabPage } from './pages/CanaryLabPage';
import { KnowledgeBasePage } from './pages/KnowledgeBasePage';
import { LoginPage } from './pages/LoginPage';
import { OverviewPage } from './pages/OverviewPage';
import { PolicyManagerPage } from './pages/PolicyManagerPage';
import { WorkspacePage } from './pages/WorkspacePage';

type Screen = 'overview' | 'workspace' | 'rag' | 'canary' | 'audit' | 'policy';

interface NavItem {
  id: Screen;
  label: string;
  section: 'workspace' | 'security';
  adminOnly: boolean;
  icon: React.ReactNode;
}

const NAV_ITEMS: NavItem[] = [
  {
    id: 'overview',
    label: 'Overview',
    section: 'workspace',
    adminOnly: false,
    icon: <LayoutDashboard className="w-4 h-4 shrink-0" strokeWidth={1.5} />,
  },
  {
    id: 'workspace',
    label: 'AI workspace',
    section: 'workspace',
    adminOnly: false,
    icon: <MessageSquareLock className="w-4 h-4 shrink-0" strokeWidth={1.5} />,
  },
  {
    id: 'rag',
    label: 'Knowledge base',
    section: 'workspace',
    adminOnly: false,
    icon: <Database className="w-4 h-4 shrink-0" strokeWidth={1.5} />,
  },
  {
    id: 'canary',
    label: 'Canary lab',
    section: 'security',
    adminOnly: true,
    icon: <FlaskConical className="w-4 h-4 shrink-0" strokeWidth={1.5} />,
  },
  {
    id: 'audit',
    label: 'Audit explorer',
    section: 'security',
    adminOnly: true,
    icon: <FileText className="w-4 h-4 shrink-0" strokeWidth={1.5} />,
  },
  {
    id: 'policy',
    label: 'Policy manager',
    section: 'security',
    adminOnly: true,
    icon: <SlidersHorizontal className="w-4 h-4 shrink-0" strokeWidth={1.5} />,
  },
];

export default function App() {
  const [user, setUser] = useState<UserInfo | null>(null);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [screen, setScreen] = useState<Screen>('overview');

  useEffect(() => {
    let mounted = true;
    (async () => {
      try {
        await api.bootstrapCsrf();
        const me = await api.me();
        if (mounted) {
          setUser(me);
          setScreen(me.role === 'SECURITY_ADMIN' ? 'canary' : 'workspace');
        }
      } catch {
        if (mounted) setUser(null);
      } finally {
        if (mounted) setCheckingAuth(false);
      }
    })();
    return () => {
      mounted = false;
    };
  }, []);

  async function handleLogout() {
    try {
      await api.logout();
    } finally {
      setUser(null);
      setScreen('overview');
    }
  }

  if (checkingAuth) {
    return (
      <div className="min-h-screen bg-bg flex items-center justify-center text-xs text-inkMuted">
        Initialising Protectial session
      </div>
    );
  }

  if (!user) {
    return (
      <LoginPage
        onLoginSuccess={(loggedIn) => {
          setUser(loggedIn);
          setScreen(loggedIn.role === 'SECURITY_ADMIN' ? 'canary' : 'workspace');
        }}
      />
    );
  }

  const isAdmin = user.role === 'SECURITY_ADMIN';
  const workspaceItems = NAV_ITEMS.filter((item) => item.section === 'workspace');
  const securityItems = NAV_ITEMS.filter((item) => item.section === 'security' && (!item.adminOnly || isAdmin));
  const activeScreen: Screen =
    !isAdmin && NAV_ITEMS.find((n) => n.id === screen)?.adminOnly ? 'workspace' : screen;

  const renderNavRow = (item: NavItem) => {
    const active = activeScreen === item.id;
    return (
      <button
        key={item.id}
        type="button"
        onClick={() => setScreen(item.id)}
        className={`w-full h-9 px-3 rounded-lg flex items-center gap-2.5 text-[13px] font-medium whitespace-nowrap transition-colors duration-150 ${
          active
            ? 'surface-active text-inkPrimary'
            : 'text-inkSecondary hover:text-inkPrimary hover:bg-white/[0.04] border border-transparent'
        }`}
      >
        <span className={active ? 'text-accent' : 'text-inkMuted'}>{item.icon}</span>
        <span>{item.label}</span>
      </button>
    );
  };

  return (
    <div className="min-h-screen bg-bg text-inkPrimary flex flex-col lg:flex-row">
      {/* Sidebar rail (248px) */}
      <aside className="w-full lg:w-[248px] bg-rail border-b lg:border-b-0 lg:border-r border-white/[0.08] flex flex-col shrink-0">
        <div className="h-16 px-4 border-b border-white/[0.08] flex items-center">
          <ProtectialLogo size={32} subtitle="Privacy gateway" />
        </div>

        <nav className="p-4 flex lg:flex-col gap-1 overflow-x-auto lg:overflow-visible flex-1" aria-label="Primary">
          <div className="hidden lg:block px-3 pb-2 text-xs text-inkMuted">Workspace</div>
          {workspaceItems.map(renderNavRow)}

          {securityItems.length > 0 && (
            <>
              <div className="hidden lg:block px-3 pt-6 pb-2 text-xs text-inkMuted">Security</div>
              {securityItems.map(renderNavRow)}
            </>
          )}
        </nav>

        <div className="p-4 border-t border-white/[0.08] space-y-3">
          <div className="px-1 space-y-0.5">
            <div className="text-[13px] font-medium text-inkPrimary truncate">{user.displayName}</div>
            <div className="font-mono text-xs text-inkMuted truncate">
              {user.role === 'SECURITY_ADMIN' ? 'Security admin' : 'Employee'}
            </div>
          </div>
          <button type="button" onClick={() => void handleLogout()} className="btn-secondary w-full h-9">
            <LogOut className="w-4 h-4 text-inkMuted" strokeWidth={1.5} />
            <span>Sign out</span>
          </button>
        </div>
      </aside>

      {/* Main viewport */}
      <div className="flex-1 flex flex-col min-w-0">
        <main key={activeScreen} className="flex-1 p-6 lg:p-8 max-w-[1440px] w-full mx-auto page-enter">
          {activeScreen === 'overview' && <OverviewPage role={user.role} />}
          {activeScreen === 'workspace' && <WorkspacePage />}
          {activeScreen === 'rag' && <KnowledgeBasePage role={user.role} />}
          {activeScreen === 'canary' && isAdmin && <CanaryLabPage />}
          {activeScreen === 'audit' && isAdmin && <AuditExplorerPage />}
          {activeScreen === 'policy' && isAdmin && <PolicyManagerPage />}
        </main>

        <footer className="px-6 lg:px-8 py-4 border-t border-white/[0.08] text-xs text-inkMuted flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <span className="w-1.5 h-1.5 rounded-full bg-semPositive" aria-hidden="true" />
            <span className="font-mono">Protectial · MockLLM offline</span>
          </div>
          <span>Single-organisation academic prototype · Not zero-knowledge · No free-text person NER</span>
        </footer>
      </div>
    </div>
  );
}
