import { useState, type FormEvent } from 'react';
import { Eye, EyeOff, Lock } from 'lucide-react';
import { api, ApiError } from '../api/client';
import type { UserInfo } from '../api/types';
import { ProtectialLogo } from '../components/ProtectialLogo';

interface Props {
  onLoginSuccess: (user: UserInfo) => void;
}

export function LoginPage({ onLoginSuccess }: Props) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const user = await api.login(username.trim(), password);
      onLoginSuccess(user);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.status === 401 ? 'Invalid username or password.' : err.message);
      } else {
        setError('Unable to reach the gateway service.');
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="min-h-screen bg-bg flex items-center justify-center p-4 sm:p-6">
      <div className="w-full max-w-[880px] grid grid-cols-1 md:grid-cols-12 surface-card overflow-hidden page-enter">
        {/* Left brand panel */}
        <section className="md:col-span-5 bg-rail p-8 flex flex-col justify-between gap-8 border-b md:border-b-0 md:border-r border-white/[0.08]">
          <div className="space-y-6">
            <ProtectialLogo size={44} variant="mark" />
            <div className="space-y-2">
              <h1 className="text-[24px] leading-tight font-medium tracking-[-0.02em] text-inkPrimary">
                Protectial
              </h1>
              <p className="text-[13px] leading-relaxed text-inkSecondary">
                Privacy and governance control plane between internal applications and AI providers.
              </p>
            </div>
          </div>

          <div className="space-y-2 text-xs text-inkMuted">
            <div className="flex items-center gap-2">
              <span className="w-1.5 h-1.5 rounded-full bg-semPositive shrink-0" aria-hidden="true" />
              <span>Single-tenant privacy gateway</span>
            </div>
            <p className="leading-relaxed">
              Detects, masks, and verifies outbound prompts, RAG queries, and provider responses with fail-closed policy enforcement.
            </p>
          </div>
        </section>

        {/* Right sign-in form */}
        <section className="md:col-span-7 p-8 flex flex-col justify-center space-y-6">
          <div>
            <h2 className="text-[18px] font-medium text-inkPrimary">Sign in</h2>
            <p className="text-[13px] text-inkSecondary mt-1">
              Enter your workspace credentials to continue
            </p>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="login-username" className="block text-xs font-medium text-inkSecondary">
                Username
              </label>
              <input
                id="login-username"
                type="text"
                autoComplete="username"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="field-input h-10"
                placeholder="employee or secadmin"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="login-password" className="block text-xs font-medium text-inkSecondary">
                Password
              </label>
              <div className="relative">
                <input
                  id="login-password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="field-input h-10 !pr-11"
                  placeholder="Enter password"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute right-0 top-0 h-10 w-10 inline-flex items-center justify-center text-inkMuted hover:text-inkPrimary"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" strokeWidth={1.5} /> : <Eye className="w-4 h-4" strokeWidth={1.5} />}
                </button>
              </div>
            </div>

            {error && (
              <div
                role="alert"
                className="rounded-lg border border-semNegative/30 bg-semNegative/10 px-3 py-2 text-xs text-[#f08083]"
              >
                {error}
              </div>
            )}

            <button type="submit" disabled={submitting} className="btn-primary w-full !h-10">
              <Lock className="w-4 h-4" strokeWidth={1.5} />
              <span>{submitting ? 'Signing in' : 'Sign in'}</span>
            </button>
          </form>

          <p className="pt-4 border-t border-white/[0.08] text-xs text-inkMuted leading-relaxed">
            Accounts are provisioned via the local bootstrap CLI with Argon2id password hashing and CSRF-protected sessions.
          </p>
        </section>
      </div>
    </main>
  );
}
