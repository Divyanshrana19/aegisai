import { useEffect, useState, type FormEvent } from 'react';
import { Plus, RefreshCw, Save, Trash2 } from 'lucide-react';
import { api, ApiError } from '../api/client';
import type {
  CustomPatternDto,
  PolicyAction,
  PolicyRuleDto,
  RestrictedTermDto,
  TermMatchMode,
} from '../api/types';
import { ToggleSwitch } from '../components/ToggleSwitch';

export function PolicyManagerPage() {
  const [rules, setRules] = useState<PolicyRuleDto[]>([]);
  const [savedSnapshots, setSavedSnapshots] = useState<Record<number, string>>({});
  const [terms, setTerms] = useState<RestrictedTermDto[]>([]);
  const [patterns, setPatterns] = useState<CustomPatternDto[]>([]);
  const [savingId, setSavingId] = useState<number | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const [newTerm, setNewTerm] = useState('');
  const [newMode, setNewMode] = useState<TermMatchMode>('EXACT');
  const [newAction, setNewAction] = useState<PolicyAction>('BLOCK');
  const [newDesc, setNewDesc] = useState('');
  const [creatingTerm, setCreatingTerm] = useState(false);

  const [patName, setPatName] = useState('');
  const [patRegex, setPatRegex] = useState('');
  const [patAction, setPatAction] = useState<PolicyAction>('BLOCK');
  const [patJurisdiction, setPatJurisdiction] = useState('GLOBAL');
  const [patDesc, setPatDesc] = useState('');
  const [creatingPat, setCreatingPat] = useState(false);

  function snapOf(r: PolicyRuleDto) {
    return `${r.action}|${r.priority}|${String(r.enabled)}|${r.description}`;
  }

  async function loadAll() {
    setLoading(true);
    setError(null);
    try {
      const [r, t, p] = await Promise.all([
        api.listPolicies(),
        api.listRestrictedTerms(),
        api.listCustomPatterns(),
      ]);
      setRules(r);
      const snaps: Record<number, string> = {};
      for (const item of r) snaps[item.id] = snapOf(item);
      setSavedSnapshots(snaps);
      setTerms(t);
      setPatterns(p);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load policies.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function updateLocalRule(id: number, patch: Partial<PolicyRuleDto>) {
    setRules((prev) => prev.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  }

  async function saveRule(rule: PolicyRuleDto) {
    setSavingId(rule.id);
    setMessage(null);
    setError(null);
    try {
      const updated = await api.updatePolicy(rule.id, {
        action: rule.action,
        priority: rule.priority,
        enabled: rule.enabled,
        description: rule.description,
      });
      setRules((prev) => prev.map((r) => (r.id === updated.id ? updated : r)));
      setSavedSnapshots((prev) => ({ ...prev, [updated.id]: snapOf(updated) }));
      setMessage(`Saved ${updated.category} (${updated.action}, enabled=${String(updated.enabled)})`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to save policy rule.');
    } finally {
      setSavingId(null);
    }
  }

  async function handleAddTerm(e: FormEvent) {
    e.preventDefault();
    if (newTerm.trim().length < 2) return;
    setCreatingTerm(true);
    setMessage(null);
    setError(null);
    try {
      const created = await api.createRestrictedTerm({
        term: newTerm.trim(),
        matchMode: newMode,
        action: newAction,
        enabled: true,
        description: newDesc.trim() || 'Admin-configured restricted term',
      });
      setTerms((prev) => [...prev, created]);
      setNewTerm('');
      setNewDesc('');
      setMessage(`Added restricted term "${created.term}"`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to create restricted term.');
    } finally {
      setCreatingTerm(false);
    }
  }

  async function handleToggleTerm(term: RestrictedTermDto) {
    setError(null);
    setMessage(null);
    try {
      const updated = await api.updateRestrictedTerm(term.id, {
        action: term.action,
        enabled: !term.enabled,
        description: term.description,
      });
      setTerms((prev) => prev.map((t) => (t.id === updated.id ? updated : t)));
      setMessage(`Updated "${updated.term}" (enabled=${String(updated.enabled)})`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update term.');
    }
  }

  async function handleChangeTermAction(term: RestrictedTermDto, action: PolicyAction) {
    setError(null);
    setMessage(null);
    try {
      const updated = await api.updateRestrictedTerm(term.id, {
        action,
        enabled: term.enabled,
        description: term.description,
      });
      setTerms((prev) => prev.map((t) => (t.id === updated.id ? updated : t)));
      setMessage(`Updated action for "${updated.term}" to ${action}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update term action.');
    }
  }

  async function handleDeleteTerm(term: RestrictedTermDto) {
    setError(null);
    setMessage(null);
    try {
      await api.deleteRestrictedTerm(term.id);
      setTerms((prev) => prev.filter((t) => t.id !== term.id));
      setMessage(`Deleted "${term.term}"`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to delete term.');
    }
  }

  async function handleAddPattern(e: FormEvent) {
    e.preventDefault();
    if (!patName.trim() || !patRegex.trim()) return;
    setCreatingPat(true);
    setMessage(null);
    setError(null);
    try {
      const created = await api.createCustomPattern({
        name: patName.trim().toUpperCase(),
        pattern: patRegex.trim(),
        action: patAction,
        jurisdiction: patJurisdiction.trim().toUpperCase() || 'GLOBAL',
        description: patDesc.trim() || 'Admin-configured safe custom pattern',
      });
      setPatterns((prev) => [...prev, created]);
      setPatName('');
      setPatRegex('');
      setPatDesc('');
      setMessage(`Added custom pattern "${created.name}"`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to create custom pattern.');
    } finally {
      setCreatingPat(false);
    }
  }

  async function handleDeletePattern(pat: CustomPatternDto) {
    setError(null);
    setMessage(null);
    try {
      await api.deleteCustomPattern(pat.id);
      setPatterns((prev) => prev.filter((p) => p.id !== pat.id));
      setMessage(`Deleted custom pattern "${pat.name}"`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to delete custom pattern.');
    }
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-[24px] sm:text-[28px] leading-tight font-medium tracking-[-0.02em] text-inkPrimary">
            Policy manager
          </h1>
          <p className="text-[13px] text-inkSecondary mt-1">
            Rules persist to PostgreSQL and apply immediately. Overlap precedence: Block &gt; Mask &gt; Allow
          </p>
        </div>
        <button type="button" onClick={() => void loadAll()} disabled={loading} className="btn-secondary">
          <RefreshCw className={`w-4 h-4 text-inkMuted ${loading ? 'animate-spin' : ''}`} strokeWidth={1.5} />
          <span>Reload</span>
        </button>
      </header>

      {message && (
        <div role="status" className="rounded-lg border border-semPositive/30 bg-semPositive/10 px-4 py-2.5 text-xs text-[#6dd4a1]">
          {message}
        </div>
      )}
      {error && (
        <div role="alert" className="rounded-lg border border-semNegative/30 bg-semNegative/10 px-4 py-2.5 text-xs text-[#f08083]">
          {error}
        </div>
      )}

      {/* Entity-category rules */}
      <section className="surface-card overflow-hidden">
        <div className="px-5 sm:px-6 py-4 border-b border-white/[0.08] flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-[15px] font-medium text-inkPrimary">Entity-category rules ({rules.length})</h2>
          <span className="font-mono text-xs text-inkMuted">Role-checked server-side</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left min-w-[820px]">
            <thead className="bg-rail text-inkMuted border-b border-white/[0.08]">
              <tr>
                <th className="py-3 px-5 font-medium">Category</th>
                <th className="py-3 px-3 font-medium">Action</th>
                <th className="py-3 px-3 font-medium">Priority</th>
                <th className="py-3 px-3 font-medium">Status</th>
                <th className="py-3 px-3 font-medium">Description</th>
                <th className="py-3 px-5 font-medium text-right">Save</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {rules.map((r) => {
                const dirty = savedSnapshots[r.id] !== undefined && savedSnapshots[r.id] !== snapOf(r);
                return (
                  <tr key={r.id} className="hover:bg-hoverRow transition-colors duration-150">
                    <td className="py-2.5 px-5 font-mono text-inkPrimary whitespace-nowrap">{r.category}</td>
                    <td className="py-2.5 px-3">
                      <select
                        value={r.action}
                        onChange={(e) => updateLocalRule(r.id, { action: e.target.value as PolicyAction })}
                        className="field-input h-8 py-1 px-2 min-w-[96px]"
                        aria-label={`Action for ${r.category}`}
                      >
                        <option value="ALLOW">Allow</option>
                        <option value="MASK">Mask</option>
                        <option value="BLOCK">Block</option>
                      </select>
                    </td>
                    <td className="py-2.5 px-3">
                      <input
                        type="number"
                        min={1}
                        max={1000}
                        value={r.priority}
                        onChange={(e) =>
                          updateLocalRule(r.id, { priority: Math.max(1, Math.min(1000, Number(e.target.value) || 1)) })
                        }
                        className="field-input h-8 py-1 px-2 w-24 min-w-[76px] font-mono tabular-nums"
                        aria-label={`Priority for ${r.category}`}
                      />
                    </td>
                    <td className="py-2.5 px-3">
                      <ToggleSwitch
                        checked={r.enabled}
                        onChange={(checked) => updateLocalRule(r.id, { enabled: checked })}
                        label={`Status for ${r.category}`}
                        showLabel={false}
                      />
                    </td>
                    <td className="py-2.5 px-3 min-w-[280px]">
                      <input
                        type="text"
                        value={r.description}
                        maxLength={512}
                        onChange={(e) => updateLocalRule(r.id, { description: e.target.value })}
                        className="field-input h-8 py-1 text-xs text-inkSecondary"
                        aria-label={`Description for ${r.category}`}
                      />
                    </td>
                    <td className="py-2.5 px-5 text-right">
                      <button
                        type="button"
                        onClick={() => void saveRule(r)}
                        disabled={savingId === r.id}
                        className={dirty ? 'btn-primary min-h-8 px-3 text-xs' : 'btn-compact'}
                      >
                        <Save className="w-3.5 h-3.5" strokeWidth={1.5} />
                        <span>{savingId === r.id ? 'Saving' : dirty ? 'Save changes' : 'Save'}</span>
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Custom Regex Patterns (ReDoS-guarded) */}
      <section className="surface-card p-5 sm:p-6 space-y-5">
        <div>
          <h2 className="text-[15px] font-medium text-inkPrimary">Custom regex patterns ({patterns.length})</h2>
          <p className="text-xs text-inkMuted mt-0.5">
            Validated against a restricted star-height-1 grammar and executed with a hard 50 ms timeout (rejects nested quantifiers, lookarounds, backreferences, and overlapping alternations).
          </p>
        </div>

        <form onSubmit={handleAddPattern} className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          <div className="md:col-span-2 space-y-1.5">
            <label htmlFor="pat-name" className="block text-xs text-inkSecondary">
              Name (A–Z, 0–9, _)
            </label>
            <input
              id="pat-name"
              type="text"
              required
              pattern="[A-Za-z0-9_]{2,64}"
              value={patName}
              onChange={(e) => setPatName(e.target.value)}
              placeholder="EMP_BADGE"
              className="field-input h-9 font-mono text-xs"
            />
          </div>
          <div className="md:col-span-3 space-y-1.5">
            <label htmlFor="pat-regex" className="block text-xs text-inkSecondary">
              Regex (2–160 chars)
            </label>
            <input
              id="pat-regex"
              type="text"
              required
              minLength={2}
              maxLength={160}
              value={patRegex}
              onChange={(e) => setPatRegex(e.target.value)}
              placeholder="BDG-\d{4}"
              className="field-input h-9 font-mono text-xs"
            />
          </div>
          <div className="md:col-span-2 space-y-1.5">
            <label htmlFor="pat-action" className="block text-xs text-inkSecondary">
              Action
            </label>
            <select
              id="pat-action"
              value={patAction}
              onChange={(e) => setPatAction(e.target.value as PolicyAction)}
              className="field-input h-9"
            >
              <option value="BLOCK">Block</option>
              <option value="MASK">Mask</option>
              <option value="ALLOW">Allow</option>
            </select>
          </div>
          <div className="md:col-span-1 space-y-1.5">
            <label htmlFor="pat-jurisdiction" className="block text-xs text-inkSecondary">
              Scope
            </label>
            <input
              id="pat-jurisdiction"
              type="text"
              maxLength={16}
              value={patJurisdiction}
              onChange={(e) => setPatJurisdiction(e.target.value)}
              className="field-input h-9 font-mono text-xs"
            />
          </div>
          <div className="md:col-span-3 space-y-1.5">
            <label htmlFor="pat-desc" className="block text-xs text-inkSecondary">
              Description
            </label>
            <input
              id="pat-desc"
              type="text"
              maxLength={512}
              value={patDesc}
              onChange={(e) => setPatDesc(e.target.value)}
              placeholder="Internal badge identifier"
              className="field-input h-9"
            />
          </div>
          <div className="md:col-span-1">
            <button
              type="submit"
              disabled={creatingPat || !patName.trim() || !patRegex.trim()}
              className="btn-primary w-full"
            >
              <Plus className="w-4 h-4" strokeWidth={1.5} />
              <span>Add</span>
            </button>
          </div>
        </form>

        {patterns.length > 0 ? (
          <div className="overflow-x-auto border-t border-white/[0.08] pt-3">
            <table className="w-full text-xs text-left min-w-[680px]">
              <thead className="text-inkMuted border-b border-white/[0.08]">
                <tr>
                  <th className="py-2.5 pr-4 font-medium">Name</th>
                  <th className="py-2.5 pr-4 font-medium">Pattern</th>
                  <th className="py-2.5 pr-4 font-medium">Action</th>
                  <th className="py-2.5 pr-4 font-medium">Scope</th>
                  <th className="py-2.5 pr-4 font-medium">Description</th>
                  <th className="py-2.5 font-medium text-right">Delete</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {patterns.map((p) => (
                  <tr key={p.id} className="hover:bg-hoverRow transition-colors duration-150">
                    <td className="py-2.5 pr-4 font-mono text-inkPrimary whitespace-nowrap">{p.name}</td>
                    <td className="py-2.5 pr-4 font-mono text-inkSecondary">{p.pattern}</td>
                    <td className="py-2.5 pr-4 text-inkSecondary">{p.action}</td>
                    <td className="py-2.5 pr-4 font-mono text-inkMuted">{p.jurisdiction}</td>
                    <td className="py-2.5 pr-4 text-inkMuted">{p.description}</td>
                    <td className="py-2.5 text-right">
                      <button
                        type="button"
                        onClick={() => void handleDeletePattern(p)}
                        className="btn-danger-compact"
                        aria-label={`Delete custom pattern ${p.name}`}
                      >
                        <Trash2 className="w-3.5 h-3.5" strokeWidth={1.5} />
                        <span>Delete</span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="rounded-lg border border-dashed border-white/[0.08] p-5 text-center text-xs text-inkMuted">
            No custom regex patterns configured yet.
          </div>
        )}
      </section>

      {/* Restricted Terms */}
      <section className="surface-card p-5 sm:p-6 space-y-5">
        <div>
          <h2 className="text-[15px] font-medium text-inkPrimary">Restricted terms ({terms.length})</h2>
          <p className="text-xs text-inkMuted mt-0.5">
            Exact, phrase, and keyword rules with bounded leetspeak normalisation (updates persist immediately)
          </p>
        </div>

        <form onSubmit={handleAddTerm} className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          <div className="md:col-span-4 space-y-1.5">
            <label htmlFor="term-input" className="block text-xs text-inkSecondary">
              Term or phrase
            </label>
            <input
              id="term-input"
              type="text"
              required
              minLength={2}
              maxLength={200}
              value={newTerm}
              onChange={(e) => setNewTerm(e.target.value)}
              placeholder="PROJECT_KAVERI_KEY"
              className="field-input h-9"
            />
          </div>
          <div className="md:col-span-2 space-y-1.5">
            <label htmlFor="term-mode" className="block text-xs text-inkSecondary">
              Match mode
            </label>
            <select
              id="term-mode"
              value={newMode}
              onChange={(e) => setNewMode(e.target.value as TermMatchMode)}
              className="field-input h-9"
            >
              <option value="EXACT">Exact</option>
              <option value="PHRASE">Phrase</option>
              <option value="KEYWORD">Keyword</option>
            </select>
          </div>
          <div className="md:col-span-2 space-y-1.5">
            <label htmlFor="term-action" className="block text-xs text-inkSecondary">
              Action
            </label>
            <select
              id="term-action"
              value={newAction}
              onChange={(e) => setNewAction(e.target.value as PolicyAction)}
              className="field-input h-9"
            >
              <option value="BLOCK">Block</option>
              <option value="MASK">Mask</option>
              <option value="ALLOW">Allow</option>
            </select>
          </div>
          <div className="md:col-span-3 space-y-1.5">
            <label htmlFor="term-desc" className="block text-xs text-inkSecondary">
              Description
            </label>
            <input
              id="term-desc"
              type="text"
              maxLength={512}
              value={newDesc}
              onChange={(e) => setNewDesc(e.target.value)}
              placeholder="Policy rationale"
              className="field-input h-9"
            />
          </div>
          <div className="md:col-span-1">
            <button type="submit" disabled={creatingTerm || newTerm.trim().length < 2} className="btn-primary w-full">
              <Plus className="w-4 h-4" strokeWidth={1.5} />
              <span>Add</span>
            </button>
          </div>
        </form>

        <div className="overflow-x-auto border-t border-white/[0.08] pt-3">
          <table className="w-full text-xs text-left min-w-[680px]">
            <thead className="text-inkMuted border-b border-white/[0.08]">
              <tr>
                <th className="py-2.5 pr-4 font-medium">Term</th>
                <th className="py-2.5 pr-4 font-medium">Mode</th>
                <th className="py-2.5 pr-4 font-medium">Action</th>
                <th className="py-2.5 pr-4 font-medium">Status</th>
                <th className="py-2.5 pr-4 font-medium">Description</th>
                <th className="py-2.5 font-medium text-right">Delete</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {terms.map((t) => (
                <tr key={t.id} className="hover:bg-hoverRow transition-colors duration-150">
                  <td className="py-2.5 pr-4 font-mono text-inkPrimary whitespace-nowrap">{t.term}</td>
                  <td className="py-2.5 pr-4 text-inkMuted">{t.matchMode}</td>
                  <td className="py-2.5 pr-4">
                    <select
                      value={t.action}
                      onChange={(e) => void handleChangeTermAction(t, e.target.value as PolicyAction)}
                      className="field-input h-8 py-1 px-2 min-w-[96px]"
                      aria-label={`Action for ${t.term}`}
                    >
                      <option value="BLOCK">Block</option>
                      <option value="MASK">Mask</option>
                      <option value="ALLOW">Allow</option>
                    </select>
                  </td>
                  <td className="py-2.5 pr-4">
                    <ToggleSwitch
                      checked={t.enabled}
                      onChange={() => void handleToggleTerm(t)}
                      label={`Toggle ${t.term}`}
                      showLabel={false}
                    />
                  </td>
                  <td className="py-2.5 pr-4 text-inkMuted">{t.description}</td>
                  <td className="py-2.5 text-right">
                    <button
                      type="button"
                      onClick={() => void handleDeleteTerm(t)}
                      className="btn-danger-compact"
                      aria-label={`Delete ${t.term}`}
                    >
                      <Trash2 className="w-3.5 h-3.5" strokeWidth={1.5} />
                      <span>Delete</span>
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
