import { useState, type FormEvent } from "react";
import { Check, Copy, Plus, Trash2 } from "lucide-react";
import type { ApiToken, Role } from "@/api/client";
import { handled, useApiTokens, useCreateApiToken, useDeleteApiToken, useMe } from "@/api/hooks";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { fullDate, timeAgo } from "@/format";
import { useNow } from "@/hooks/useNow";
import { copyText } from "@/lib/clipboard";
import { withBase } from "@/lib/base";

const roleItems: Record<Role, string> = { viewer: "Read-only", admin: "Admin" };
const expiryItems: Record<string, string> = { never: "Never expires", "30": "30 days", "90": "90 days", "365": "1 year" };

/** Lists, creates and revokes API tokens (admins only). */
export function TokensDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { data: me } = useMe();
  const tokens = useApiTokens(open);
  // The new token's secret, shown until the dialog closes.
  const [created, setCreated] = useState<string | null>(null);

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        onOpenChange(o);
        if (!o) setCreated(null);
      }}
    >
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>API tokens</DialogTitle>
        </DialogHeader>
        <DialogBody>
          <DialogDescription>
            For scripts and integrations such as Home Assistant: send <code>Authorization: Bearer &lt;token&gt;</code>{" "}
            to the <a href={withBase("/api/docs")} className="underline">REST API</a>.
          </DialogDescription>
          {me?.auth_mode === "none" && (
            <Alert>
              <AlertTitle>Login is off</AlertTitle>
              <AlertDescription>
                With auth mode <code>none</code> the API is open to everyone and tokens are not checked. They take effect
                once login (OIDC or proxy) is enabled.
              </AlertDescription>
            </Alert>
          )}
          {created && <NewToken token={created} />}
          <ul className="-mx-4 divide-y border-y">
            {tokens.data?.map((t) => (
              <TokenRow key={t.id} token={t} />
            ))}
            {tokens.data?.length === 0 && <li className="px-4 py-3 text-sm text-muted-foreground">No API tokens yet.</li>}
            {tokens.error && <li className="px-4 py-3 text-sm text-destructive">{tokens.error.message}</li>}
          </ul>
          <CreateTokenForm onCreated={setCreated} />
        </DialogBody>
      </DialogContent>
    </Dialog>
  );
}

function NewToken({ token }: { token: string }) {
  const [copied, setCopied] = useState(false);
  const copy = handled(async (near: HTMLElement) => {
    await copyText(token, near);
    setCopied(true);
  });
  return (
    <Alert>
      <AlertTitle>Copy the new token now</AlertTitle>
      <AlertDescription className="space-y-2">
        <p>It will not be shown again.</p>
        <div className="flex gap-2">
          <Input readOnly value={token} className="font-mono text-xs" onFocus={(e) => e.target.select()} aria-label="New API token" />
          <Button variant="outline" onClick={(e) => copy(e.currentTarget)} aria-label="Copy token">
            {copied ? <Check /> : <Copy />} {copied ? "Copied" : "Copy"}
          </Button>
        </div>
      </AlertDescription>
    </Alert>
  );
}

function TokenRow({ token }: { token: ApiToken }) {
  const remove = useDeleteApiToken();
  const [confirm, setConfirm] = useState(false);
  const now = useNow();
  const expired = token.expires_at != null && new Date(token.expires_at).getTime() < now;

  return (
    <li className="flex items-center gap-3 px-4 py-2">
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-2">
          <span className="truncate text-sm font-medium">{token.name}</span>
          <Badge variant={token.role === "admin" ? "default" : "secondary"}>{roleItems[token.role]}</Badge>
          {expired && <Badge variant="destructive">expired</Badge>}
        </div>
        <p className="text-xs text-muted-foreground">
          <code>{token.prefix}…</code>
          {" · "}
          <span title={fullDate(token.created_at)}>
            created {timeAgo(token.created_at, now)}
            {token.created_by && ` by ${token.created_by}`}
          </span>
          {" · "}
          <span title={fullDate(token.last_used_at)}>last used {timeAgo(token.last_used_at, now)}</span>
          {token.expires_at && !expired && (
            <>
              {" · "}
              <span title={fullDate(token.expires_at)}>expires {timeAgo(token.expires_at, now)}</span>
            </>
          )}
        </p>
      </div>
      <Button
        variant="ghost"
        size="icon-sm"
        className="text-destructive hover:text-destructive"
        onClick={() => setConfirm(true)}
        aria-label={`Revoke ${token.name}`}
      >
        <Trash2 />
      </Button>
      <ConfirmDialog
        open={confirm}
        onOpenChange={(o) => {
          setConfirm(o);
          if (!o) remove.reset();
        }}
        title={`Revoke "${token.name}"?`}
        description="Anything using this token loses access immediately."
        confirmLabel="Revoke"
        onConfirm={() => remove.mutate(token.id, { onSuccess: () => setConfirm(false) })}
        pending={remove.isPending}
        error={remove.error?.message}
      />
    </li>
  );
}

function CreateTokenForm({ onCreated }: { onCreated: (token: string) => void }) {
  const create = useCreateApiToken();
  const [name, setName] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [expiry, setExpiry] = useState("never");

  const submit = handled(async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    const res = await create.mutateAsync({
      name: name.trim(),
      role,
      expires_in_days: expiry === "never" ? null : Number(expiry),
    });
    onCreated(res.token);
    setName("");
  });

  return (
    <form onSubmit={submit} className="space-y-2">
      <Label htmlFor="token-name">New token</Label>
      <div className="flex flex-wrap gap-2">
        <Input
          id="token-name"
          className="min-w-40 flex-1"
          placeholder="What is it for?"
          maxLength={100}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <Select items={roleItems} value={role} onValueChange={(v) => v && setRole(v as Role)}>
          <SelectTrigger aria-label="Role" className="w-32">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {Object.entries(roleItems).map(([value, label]) => (
              <SelectItem key={value} value={value}>
                {label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select items={expiryItems} value={expiry} onValueChange={(v) => setExpiry(v ?? "never")}>
          <SelectTrigger aria-label="Expiry" className="w-36">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {Object.entries(expiryItems).map(([value, label]) => (
              <SelectItem key={value} value={value}>
                {label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Button type="submit" disabled={create.isPending || !name.trim()}>
          <Plus /> Create
        </Button>
      </div>
      {create.error && <p className="text-xs text-destructive">{create.error.message}</p>}
    </form>
  );
}
