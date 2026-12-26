import { useEffect, useRef, useState, type FormEvent } from 'react';
import { RefreshCw, Search, Trash2, Upload } from 'lucide-react';
import { api, ApiError } from '../api/client';
import type { DocumentVisibility, RagDocumentDto, RagSearchResultDto, Role } from '../api/types';
import { formatStatusLabel } from '../lib/format';

interface Props {
  role: Role;
}

export function KnowledgeBasePage({ role }: Props) {
  const [docs, setDocs] = useState<RagDocumentDto[]>([]);
  const [title, setTitle] = useState('');
  const [filename, setFilename] = useState('');
  const [visibility, setVisibility] = useState<DocumentVisibility>('ORG');
  const [contentText, setContentText] = useState('');
  const [query, setQuery] = useState('');
  const [hits, setHits] = useState<RagSearchResultDto[]>([]);
  const [searchedOnce, setSearchedOnce] = useState(false);
  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [searching, setSearching] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const isAdmin = role === 'SECURITY_ADMIN';

  async function loadDocs() {
    setLoading(true);
    setError(null);
    try {
      setDocs(await api.listRagDocuments());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load RAG documents.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadDocs();
  }, []);

  async function handleIngest(e: FormEvent) {
    e.preventDefault();
    if (!title.trim() || !contentText.trim()) return;
    setUploading(true);
    setError(null);
    setMessage(null);
    try {
      const created = await api.uploadRagDocument({
        title: title.trim(),
        filename: filename.trim() || 'policy-note.md',
        visibility,
        contentText,
      });
      setDocs((prev) => [created, ...prev]);
      setTitle('');
      setFilename('');
      setContentText('');
      setMessage(
        `Ingested "${created.title}" (${created.chunkCount} chunk(s), ${created.sanitizedChunkCount} sanitized, ${created.blockedChunkCount} blocked, ${created.injectionFlaggedCount} injection-flagged).`
      );
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Document ingestion failed.');
    } finally {
      setUploading(false);
    }
  }

  async function handleFileSelect(file: File | undefined) {
    if (!file) return;
    setError(null);
    setMessage(null);
    const derivedTitle = file.name.replace(/\.[^.]+$/, '');
    setTitle((prev) => prev || derivedTitle);
    setFilename(file.name);
    if (file.name.toLowerCase().endsWith('.pdf')) {
      setUploading(true);
      try {
        const buf = await file.arrayBuffer();
        const bytes = new Uint8Array(buf);
        let bin = '';
        for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
        const created = await api.uploadRagDocument({
          title: derivedTitle,
          filename: file.name,
          visibility,
          contentBase64: btoa(bin),
        });
        setDocs((prev) => [created, ...prev]);
        setTitle('');
        setFilename('');
        setMessage(`Ingested PDF "${created.title}" (${created.chunkCount} chunk(s)).`);
      } catch (err) {
        setError(err instanceof ApiError ? err.message : 'PDF ingestion failed.');
      } finally {
        setUploading(false);
        if (fileInputRef.current) fileInputRef.current.value = '';
      }
      return;
    }
    const text = await file.text();
    setContentText(text);
    if (fileInputRef.current) fileInputRef.current.value = '';
  }

  async function handleSearch(e: FormEvent) {
    e.preventDefault();
    if (!query.trim()) return;
    setSearching(true);
    setSearchedOnce(true);
    setError(null);
    try {
      setHits(await api.searchRag(query.trim(), 5));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'RAG search failed.');
      setHits([]);
    } finally {
      setSearching(false);
    }
  }

  async function handleDelete(doc: RagDocumentDto) {
    setError(null);
    setMessage(null);
    try {
      await api.deleteRagDocument(doc.id);
      setDocs((prev) => prev.filter((d) => d.id !== doc.id));
      setMessage(`Deleted "${doc.title}" and cascaded chunks.`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to delete document.');
    }
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-[24px] sm:text-[28px] leading-tight font-medium tracking-[-0.02em] text-inkPrimary">
            Knowledge base
          </h1>
          <p className="text-[13px] text-inkSecondary mt-1">
            TXT, Markdown, and PDF indexing with pre-embedding privacy scanning, query sanitization, and role-scoped retrieval
          </p>
        </div>
        <button type="button" onClick={() => void loadDocs()} disabled={loading} className="btn-secondary">
          <RefreshCw className={`w-4 h-4 text-inkMuted ${loading ? 'animate-spin' : ''}`} strokeWidth={1.5} />
          <span>Refresh</span>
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

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-6 surface-card p-5 sm:p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-[15px] font-medium text-inkPrimary">Ingest document</h2>
            <div>
              <input
                ref={fileInputRef}
                id="rag-file-upload"
                type="file"
                accept=".txt,.md,.markdown,.pdf"
                className="sr-only"
                onChange={(e) => void handleFileSelect(e.target.files?.[0])}
              />
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                disabled={uploading}
                className="btn-compact"
              >
                <Upload className="w-3.5 h-3.5 text-inkMuted" strokeWidth={1.5} />
                <span>Load file or PDF</span>
              </button>
            </div>
          </div>
          <form onSubmit={handleIngest} className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="sm:col-span-2 space-y-1">
                <label htmlFor="rag-title" className="block text-xs text-inkSecondary">
                  Document title
                </label>
                <input
                  id="rag-title"
                  type="text"
                  required
                  placeholder="Retention policy summary"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  className="field-input h-9"
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="rag-visibility" className="block text-xs text-inkSecondary">
                  Visibility
                </label>
                <select
                  id="rag-visibility"
                  value={visibility}
                  onChange={(e) => setVisibility(e.target.value as DocumentVisibility)}
                  className="field-input h-9 px-2"
                >
                  <option value="ORG">Organisation</option>
                  <option value="PRIVATE">Private</option>
                  {isAdmin && <option value="ADMIN_ONLY">Admin only</option>}
                </select>
              </div>
            </div>
            <div className="space-y-1">
              <label htmlFor="rag-filename" className="block text-xs text-inkSecondary">
                Source filename
              </label>
              <input
                id="rag-filename"
                type="text"
                value={filename}
                onChange={(e) => setFilename(e.target.value)}
                placeholder="policy-note.md"
                className="field-input h-9 font-mono text-xs"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="rag-content" className="block text-xs text-inkSecondary">
                Document text
              </label>
              <textarea
                id="rag-content"
                rows={5}
                value={contentText}
                onChange={(e) => setContentText(e.target.value)}
                placeholder="Paste TXT or Markdown content (masked chunks redacted, blocked chunks quarantined prior to embedding)..."
                className="field-input font-mono text-xs leading-relaxed"
              />
            </div>
            <button type="submit" disabled={uploading || !title.trim() || !contentText.trim()} className="btn-primary">
              <Upload className="w-4 h-4" strokeWidth={1.5} />
              <span>{uploading ? 'Scanning & indexing' : 'Scan & ingest'}</span>
            </button>
          </form>
        </section>

        <section className="xl:col-span-6 surface-card p-5 sm:p-6 space-y-4">
          <div>
            <h2 className="text-[15px] font-medium text-inkPrimary">Search sanitized index</h2>
            <p className="text-xs text-inkMuted mt-0.5">
              Queries are sanitized and egress-checked before embedding. Default LOCAL_HASH is lexical, not neural semantic search.
            </p>
          </div>
          <form onSubmit={handleSearch} className="flex flex-wrap sm:flex-nowrap gap-2">
            <div className="relative flex-1 min-w-[180px]">
              <label htmlFor="rag-search-input" className="sr-only">
                Search query
              </label>
              <Search className="w-4 h-4 text-inkMuted absolute left-3 top-2.5 pointer-events-none" strokeWidth={1.5} />
              <input
                id="rag-search-input"
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Query authorized chunks"
                className="field-input h-9 !pl-9"
              />
            </div>
            <button type="submit" disabled={searching || !query.trim()} className="btn-primary shrink-0">
              <span>{searching ? 'Searching' : 'Search'}</span>
            </button>
          </form>
          <div className="space-y-3 max-h-[280px] overflow-y-auto">
            {hits.length > 0 ? (
              hits.map((h) => (
                <div key={h.chunkId} className="surface-raised p-3.5 space-y-1.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium text-inkPrimary">
                      {h.title} · chunk {h.chunkIndex}
                    </span>
                    <span className="font-mono text-inkMuted tabular-nums">
                      score {h.score.toFixed(3)} · redacted {h.redactedEntityCount}
                      {h.injectionSuspected ? ' · injection flagged' : ''}
                    </span>
                  </div>
                  <p className="font-mono text-[11px] text-inkSecondary whitespace-pre-wrap break-words">
                    {h.sanitizedText}
                  </p>
                </div>
              ))
            ) : (
              <div className="rounded-lg border border-dashed border-white/[0.08] p-6 text-center text-xs text-inkMuted">
                {searchedOnce
                  ? 'No authorized chunks matched this query.'
                  : 'Enter a query to search sanitized document chunks.'}
              </div>
            )}
          </div>
        </section>
      </div>

      <section className="surface-card overflow-hidden">
        <div className="px-5 sm:px-6 py-4 border-b border-white/[0.08] flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-[15px] font-medium text-inkPrimary">Indexed documents ({docs.length})</h2>
          <span className="font-mono text-xs text-inkMuted">Role-scoped access control</span>
        </div>
        {docs.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left min-w-[760px]">
              <thead className="bg-rail text-inkMuted border-b border-white/[0.08]">
                <tr>
                  <th className="py-3 px-5 font-medium">Title</th>
                  <th className="py-3 px-3 font-medium">Type</th>
                  <th className="py-3 px-3 font-medium">Visibility</th>
                  <th className="py-3 px-3 font-medium">Embeddings</th>
                  <th className="py-3 px-3 font-medium text-right">Chunks</th>
                  <th className="py-3 px-3 font-medium text-right">Sanitized</th>
                  <th className="py-3 px-3 font-medium text-right">Blocked</th>
                  <th className="py-3 px-3 font-medium text-right">Flags</th>
                  <th className="py-3 px-5 font-medium text-right">Delete</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {docs.map((d) => (
                  <tr key={d.id} className="hover:bg-hoverRow transition-colors">
                    <td className="py-2.5 px-5 text-inkPrimary font-medium">{d.title}</td>
                    <td className="py-2.5 px-3 font-mono text-inkMuted">{d.docType}</td>
                    <td className="py-2.5 px-3 text-inkSecondary">{formatStatusLabel(d.visibility)}</td>
                    <td className="py-2.5 px-3 text-inkMuted">{formatStatusLabel(d.embeddingProvider)}</td>
                    <td className="py-2.5 px-3 font-mono text-right tabular-nums">{d.chunkCount}</td>
                    <td className="py-2.5 px-3 font-mono text-right tabular-nums">{d.sanitizedChunkCount}</td>
                    <td className="py-2.5 px-3 font-mono text-right tabular-nums">{d.blockedChunkCount}</td>
                    <td className="py-2.5 px-3 font-mono text-right tabular-nums">{d.injectionFlaggedCount}</td>
                    <td className="py-2.5 px-5 text-right">
                      <button
                        type="button"
                        onClick={() => void handleDelete(d)}
                        className="btn-danger-compact"
                        aria-label={`Delete ${d.title}`}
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
          <div className="p-8 text-center text-[13px] text-inkMuted">No documents indexed yet.</div>
        )}
      </section>
    </div>
  );
}
