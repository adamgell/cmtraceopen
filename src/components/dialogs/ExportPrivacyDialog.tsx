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

interface ExportPrivacyDialogProps {
  title: string;
  returnFocusTo: HTMLElement | null;
  onCancel: () => void;
  onChoose: (privacy: ExportPrivacy) => void;
}

export function ExportPrivacyDialog({
  title, returnFocusTo, onCancel, onChoose,
}: ExportPrivacyDialogProps) {
  const noticeId = useId();
  const cancelRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    cancelRef.current?.focus();
    return () => {
      returnFocusTo?.focus({ preventScroll: true });
    };
  }, [returnFocusTo]);

  return (
    <Dialog open onOpenChange={(_, data) => { if (!data.open) onCancel(); }}>
      <DialogSurface aria-describedby={noticeId} style={{ maxWidth: "460px" }}>
        <DialogBody>
          <DialogTitle>{title}</DialogTitle>
          <DialogContent>
            <div id={noticeId}>
              Masked hides recognized identifiers.{" "}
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
            <Button ref={cancelRef} onClick={onCancel}>Cancel</Button>
            <div style={{ display: "flex", marginInlineStart: "auto", gap: tokens.spacingHorizontalS }}>
              <Button onClick={() => onChoose("masked")}>Masked</Button>
              <Button onClick={() => onChoose("full")}>Full</Button>
            </div>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}
