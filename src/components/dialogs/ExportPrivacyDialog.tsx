import { useEffect, useId, useRef } from "react";
import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  tokens,
} from "@fluentui/react-components";

export type ExportPrivacy = "masked" | "full";

export interface ExportPrivacyRequest {
  title: string;
  maskedDescription?: string;
  returnFocusTo: HTMLElement | null;
  onCancel: () => void;
  onChoose: (privacy: ExportPrivacy) => void;
}

export function ExportPrivacyDialog({ request }: { request: ExportPrivacyRequest | null }) {
  const noticeId = useId();
  const cancelRef = useRef<HTMLButtonElement>(null);
  const open = request !== null;
  const returnFocusTo = request?.returnFocusTo;

  useEffect(() => {
    if (!open) return;
    cancelRef.current?.focus();
    return () => {
      returnFocusTo?.focus({ preventScroll: true });
    };
  }, [open, returnFocusTo]);

  // Keep Fluent's modal manager mounted while it restores background accessibility.
  return (
    <Dialog open={open} onOpenChange={(_, data) => { if (!data.open) request?.onCancel(); }}>
      <DialogSurface aria-describedby={noticeId} style={{ maxWidth: "460px" }}>
        <DialogBody>
          <DialogTitle>{request?.title}</DialogTitle>
          <DialogContent>
            <div id={noticeId}>
              {request?.maskedDescription ?? "Masked hides recognized identifiers."}{" "}
              <strong>Full includes unmasked identifiers.</strong>{" "}
              The full export may also contain secrets. Share it only with authorized recipients.
            </div>
          </DialogContent>
          <DialogActions
            style={{
              gridColumn: "1 / -1",
              justifySelf: "stretch",
              display: "flex",
              flexDirection: "row",
              flexWrap: "wrap",
              gap: tokens.spacingHorizontalS,
            }}
          >
            <Button ref={cancelRef} onClick={request?.onCancel}>Cancel</Button>
            <div style={{ display: "flex", marginInlineStart: "auto", gap: tokens.spacingHorizontalS }}>
              <Button onClick={request ? () => request.onChoose("masked") : undefined}>Masked</Button>
              <Button onClick={request ? () => request.onChoose("full") : undefined}>Full</Button>
            </div>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}
