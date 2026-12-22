import {
  Button,
  Menu,
  MenuItem,
  MenuList,
  MenuPopover,
  MenuTrigger,
  SplitButton,
  tokens,
} from "@fluentui/react-components";
import {
  Camera16Regular,
  ChevronDown12Regular,
  ClipboardPaste16Regular,
  DocumentText16Regular,
  FolderOpen16Regular,
} from "@fluentui/react-icons";
import { useAppActions } from "../../hooks/use-app-actions";
import { getLogListMetrics } from "../../lib/log-accessibility";
import { useUiStore } from "../../stores/ui-store";

/** Runs a load action, logging instead of leaving a rejected promise unhandled. */
function run(label: string, action: () => Promise<void>) {
  void action().catch((error) => {
    console.error(`[dsregcmd-toolbar] ${label} failed`, error);
  });
}

export function EmptySourceActions() {
  const {
    commandState,
    captureDsregcmdSource,
    pasteDsregcmdSource,
    openSourceFileDialog,
    openSourceFolderDialog,
  } = useAppActions();

  return (
    <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 16 }}>
      {([
        ["Capture now", captureDsregcmdSource, Camera16Regular],
        ["Paste", pasteDsregcmdSource, ClipboardPaste16Regular],
        ["Open file", openSourceFileDialog, DocumentText16Regular],
        ["Open folder", openSourceFolderDialog, FolderOpen16Regular],
      ] as const).map(([label, action, Icon]) => (
        <Button
          key={label}
          icon={<Icon />}
          appearance={label === "Capture now" ? "primary" : "secondary"}
          disabled={!commandState.canOpenSources}
          onClick={() => run(label, action)}
        >
          {label}
        </Button>
      ))}
    </div>
  );
}

export function DsregcmdToolbarAction() {
  const logListFontSize = useUiStore((s) => s.logListFontSize);
  const {
    commandState,
    openSourceFileDialog,
    openSourceFolderDialog,
    pasteDsregcmdSource,
    captureDsregcmdSource,
  } = useAppActions();
  // Same value the load handlers guard on, so controls and handlers agree.
  const isBusy = !commandState.canOpenSources;

  const capture = () => run("capture", captureDsregcmdSource);
  const paste = () => run("paste", pasteDsregcmdSource);
  const openFile = () => run("open file", openSourceFileDialog);
  const openFolder = () => run("open folder", openSourceFolderDialog);

  const linkFontSize = Math.max(
    10,
    getLogListMetrics(logListFontSize).fontSize - 2,
  );
  const baseLinkStyle = {
    fontSize: linkFontSize,
    minWidth: 0,
  };
  // Only color while enabled so Fluent's disabled color still wins.
  const linkStyle = isBusy
    ? baseLinkStyle
    : { ...baseLinkStyle, color: tokens.colorNeutralForeground3 };

  return (
    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
      <Menu positioning="below-end">
        <MenuTrigger disableButtonEnhancement>
          {(triggerProps) => (
            <SplitButton
              appearance="primary"
              size="small"
              disabled={isBusy}
              menuButton={{
                ...triggerProps,
                "aria-label": "More capture options",
              }}
              primaryActionButton={{ onClick: capture }}
              icon={<Camera16Regular />}
              menuIcon={<ChevronDown12Regular />}
            >
              Capture now
            </SplitButton>
          )}
        </MenuTrigger>
        <MenuPopover>
          <MenuList>
            <MenuItem icon={<ClipboardPaste16Regular />} onClick={paste}>
              Paste
            </MenuItem>
            <MenuItem icon={<DocumentText16Regular />} onClick={openFile}>
              Open text file...
            </MenuItem>
            <MenuItem icon={<FolderOpen16Regular />} onClick={openFolder}>
              Open evidence folder...
            </MenuItem>
          </MenuList>
        </MenuPopover>
      </Menu>
      <span
        style={{
          display: "inline-flex",
          alignItems: "center",
          gap: 2,
          color: tokens.colorNeutralForeground3,
          fontSize: linkFontSize,
        }}
      >
        <span aria-hidden="true">or</span>
        <Button
          appearance="subtle"
          size="small"
          disabled={isBusy}
          style={linkStyle}
          onClick={paste}
        >
          Paste
        </Button>
        <span aria-hidden="true">&middot;</span>
        <Button
          appearance="subtle"
          size="small"
          disabled={isBusy}
          style={linkStyle}
          onClick={openFile}
        >
          Open file...
        </Button>
        <span aria-hidden="true">&middot;</span>
        <Button
          appearance="subtle"
          size="small"
          disabled={isBusy}
          style={linkStyle}
          onClick={openFolder}
        >
          Open folder...
        </Button>
      </span>
    </div>
  );
}
