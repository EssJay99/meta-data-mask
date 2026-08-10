import { useRef, useState } from "react";

import { inspectFileBytes, scrubFileBytes } from "./lib/bridge";

type ScrubJob = {
  name: string;
  status: "ready" | "clean" | "error";
  detail: string;
  downloadUrl?: string;
  downloadName?: string;
};

type FileScrubPanelProps = {
  enabled: boolean;
  onScrubComplete: (hadMetadata: boolean) => void;
};

export function FileScrubPanel({ enabled, onScrubComplete }: FileScrubPanelProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [jobs, setJobs] = useState<ScrubJob[]>([]);
  const [isDragging, setIsDragging] = useState(false);
  const [busy, setBusy] = useState(false);

  async function handleFiles(fileList: FileList | null) {
    if (!enabled || !fileList || fileList.length === 0) {
      return;
    }

    setBusy(true);
    const nextJobs: ScrubJob[] = [];
    let removedAny = false;

    for (const file of Array.from(fileList)) {
      try {
        const bytes = new Uint8Array(await file.arrayBuffer());
        const inspection = await inspectFileBytes(bytes);
        const scrubbed = await scrubFileBytes(bytes);
        const payload = Uint8Array.from(scrubbed.bytes);
        const blob = new Blob([payload], {
          type: file.type || "application/octet-stream",
        });
        const downloadUrl = URL.createObjectURL(blob);
        const downloadName = withScrubbedSuffix(file.name);
        if (scrubbed.removedSegments > 0 || inspection.hasIdentityMetadata) {
          removedAny = true;
        }
        nextJobs.push({
          name: file.name,
          status: scrubbed.removedSegments > 0 ? "clean" : "ready",
          detail:
            scrubbed.removedSegments > 0
              ? `Removed ${scrubbed.removedSegments} metadata segment(s).`
              : "No removable identity metadata found.",
          downloadUrl,
          downloadName,
        });
      } catch (error) {
        nextJobs.push({
          name: file.name,
          status: "error",
          detail:
            error instanceof Error
              ? error.message
              : "Unable to scrub this file.",
        });
      }
    }

    setJobs((current) => {
      for (const job of current) {
        if (job.downloadUrl) {
          URL.revokeObjectURL(job.downloadUrl);
        }
      }
      return nextJobs;
    });
    onScrubComplete(removedAny || nextJobs.some((job) => job.status === "clean"));
    setBusy(false);
  }

  return (
    <section className="tool-panel" aria-labelledby="scrub-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">Before you share</p>
          <h2 id="scrub-heading">File Scrub</h2>
        </div>
        <span className="local-only">JPEG · PNG · stays on device</span>
      </div>

      <div
        className={`drop-zone ${isDragging ? "drop-zone--active" : ""} ${
          !enabled ? "drop-zone--disabled" : ""
        }`}
        onDragEnter={(event) => {
          event.preventDefault();
          if (enabled) {
            setIsDragging(true);
          }
        }}
        onDragOver={(event) => event.preventDefault()}
        onDragLeave={() => setIsDragging(false)}
        onDrop={(event) => {
          event.preventDefault();
          setIsDragging(false);
          void handleFiles(event.dataTransfer.files);
        }}
      >
        <p>
          {enabled
            ? "Drop photos here to strip GPS, camera serials, and other silent identity metadata."
            : "Enable File Scrub to process media locally."}
        </p>
        <button
          className="secondary-action"
          disabled={!enabled || busy}
          onClick={() => inputRef.current?.click()}
        >
          {busy ? "Scrubbing…" : "Choose files"}
        </button>
        <input
          ref={inputRef}
          type="file"
          accept="image/jpeg,image/png,.jpg,.jpeg,.png"
          multiple
          hidden
          onChange={(event) => void handleFiles(event.target.files)}
        />
      </div>

      {jobs.length > 0 ? (
        <ul className="job-list">
          {jobs.map((job) => (
            <li key={job.name}>
              <div>
                <strong>{job.name}</strong>
                <p>{job.detail}</p>
              </div>
              {job.downloadUrl ? (
                <a className="text-link" href={job.downloadUrl} download={job.downloadName}>
                  Download scrubbed
                </a>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}

function withScrubbedSuffix(name: string): string {
  const dot = name.lastIndexOf(".");
  if (dot <= 0) {
    return `${name}.scrubbed`;
  }
  return `${name.slice(0, dot)}.scrubbed${name.slice(dot)}`;
}
