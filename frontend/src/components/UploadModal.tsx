import { useState, type DragEvent } from "react";
import { Upload, X, FileCheck2 } from "lucide-react";

interface UploadPayload {
  before: File;
  after: File;
  inventory?: File | null;
  invariants?: File | null;
  traffic?: File | null;
}

interface DropZoneProps {
  label: string;
  required?: boolean;
  hint: string;
  file: File | null;
  onFile: (f: File | null) => void;
}

function DropZone({ label, required, hint, file, onFile }: DropZoneProps) {
  const [dragging, setDragging] = useState(false);

  const handleDrop = (e: DragEvent<HTMLLabelElement>) => {
    e.preventDefault();
    setDragging(false);
    const dropped = e.dataTransfer.files?.[0];
    if (dropped) onFile(dropped);
  };

  return (
    <label
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={handleDrop}
      className={`flex cursor-pointer items-center justify-between gap-3 rounded-md border border-dashed px-3 py-2.5 transition-colors ${
        dragging
          ? "border-[#e09b3d] bg-[#e09b3d]/10"
          : file
            ? "border-[#4ab07a]/60 bg-[#4ab07a]/5"
            : "border-[#282e39] bg-[#0f1115] hover:border-[#3c4556] hover:bg-[#1c2028]"
      }`}
    >
      <div className="min-w-0">
        <div className="flex items-center gap-1.5 font-sans text-[12px] font-medium text-[#edf0f5]">
          {file ? (
            <FileCheck2 className="h-3.5 w-3.5 shrink-0 text-[#4ab07a]" />
          ) : (
            <Upload className="h-3.5 w-3.5 shrink-0 text-[#6e7787]" />
          )}
          <span className="truncate">{label}</span>
          {required && <span className="text-[#e05d5d]">*</span>}
        </div>
        <div className="mt-0.5 truncate pl-5 text-[11px] text-[#6e7787]">
          {file ? (
            <span className="font-mono text-[#9ba3b2]">{file.name}</span>
          ) : (
            hint
          )}
        </div>
      </div>
      {file ? (
        <button
          type="button"
          onClick={(e) => {
            e.preventDefault();
            onFile(null);
          }}
          className="rounded p-1 text-[#6e7787] hover:bg-[#1c2028] hover:text-[#edf0f5]"
          aria-label={`Remove ${label}`}
        >
          <X className="h-3.5 w-3.5" />
        </button>
      ) : (
        <span className="shrink-0 rounded border border-[#282e39] bg-[#15181e] px-2 py-0.5 font-sans text-[11px] text-[#9ba3b2]">
          Browse
        </span>
      )}
      <input
        type="file"
        className="sr-only"
        onChange={(e) => onFile(e.target.files?.[0] ?? null)}
      />
    </label>
  );
}

interface ModalProps {
  open: boolean;
  loading: boolean;
  onClose: () => void;
  onSubmit: (files: UploadPayload) => void;
}

export function UploadModal({ open, loading, onClose, onSubmit }: ModalProps) {
  const [before, setBefore] = useState<File | null>(null);
  const [after, setAfter] = useState<File | null>(null);
  const [inventory, setInventory] = useState<File | null>(null);
  const [invariants, setInvariants] = useState<File | null>(null);
  const [traffic, setTraffic] = useState<File | null>(null);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg rounded-lg border border-[#282e39] bg-[#15181e]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-[#282e39] px-5 py-3.5">
          <div>
            <h2 className="font-sans text-[14px] font-semibold text-[#edf0f5]">
              Upload Policy Snapshots
            </h2>
            <p className="mt-0.5 font-sans text-[12px] text-[#9ba3b2]">
              Supports Terraform plan JSON, Kubernetes YAML, iptables-save, or nftables JSON.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1.5 text-[#6e7787] transition-colors hover:bg-[#1c2028] hover:text-[#edf0f5]"
            aria-label="Close modal"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (!before || !after) return;
            onSubmit({ before, after, inventory, invariants, traffic });
            onClose();
          }}
          className="space-y-2.5 p-5"
        >
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <DropZone
              label="Before Policy"
              required
              hint="Drop baseline snapshot"
              file={before}
              onFile={setBefore}
            />
            <DropZone
              label="After Policy"
              required
              hint="Drop proposed snapshot"
              file={after}
              onFile={setAfter}
            />
          </div>

          <DropZone
            label="Inventory"
            hint="Optional SG CIDR map or K8s Pod/Namespace YAML"
            file={inventory}
            onFile={setInventory}
          />
          <DropZone
            label="Invariants"
            hint="Optional invariants.yaml (must_block / must_allow)"
            file={invariants}
            onFile={setInvariants}
          />
          <DropZone
            label="Observed Traffic"
            hint="Optional PCAP, Zeek conn.log, or AWS VPC Flow Log"
            file={traffic}
            onFile={setTraffic}
          />

          <div className="flex items-center justify-end gap-2 border-t border-[#282e39] pt-4">
            <button
              type="button"
              onClick={onClose}
              className="rounded-md border border-[#282e39] bg-[#15181e] px-3 py-1.5 font-sans text-[12px] font-medium text-[#9ba3b2] transition-colors hover:bg-[#1c2028] hover:text-[#edf0f5]"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={!before || !after || loading}
              className="rounded-md border border-[#e09b3d]/70 bg-[#e09b3d]/15 px-3.5 py-1.5 font-sans text-[12px] font-medium text-[#e09b3d] transition-colors hover:bg-[#e09b3d]/25 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Verify with Z3
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
