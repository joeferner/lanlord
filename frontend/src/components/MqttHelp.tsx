import { Info } from "lucide-react";
import { useMqttStatus, useSettings } from "@/api/hooks";
import { Button } from "@/components/ui/button";
import { mqttStatusText } from "@/lib/mqtt";
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";

/** An info button that explains publishing to MQTT and how to set up Home Assistant. */
export function MqttHelp() {
  const { data: status } = useMqttStatus();
  const { data: settings } = useSettings();
  const prefix = status?.topic_prefix ?? "lanlord";
  // How long a phone that left takes to show as away: offline after this many missed scans.
  const awayMinutes = settings ? Math.round((settings.scan_interval_secs * settings.offline_after_sweeps) / 60) : null;
  return (
    <Dialog>
      <DialogTrigger
        render={<Button variant="ghost" size="icon-sm" aria-label="About MQTT and Home Assistant" title="About MQTT and Home Assistant" />}
      >
        <Info />
      </DialogTrigger>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>MQTT and Home Assistant</DialogTitle>
        </DialogHeader>
        <DialogBody>
          <DialogDescription>
            lanlord can publish whether chosen devices are on the network over MQTT. Home Assistant turns that into a home/away
            tracker per device, so a phone can tell it who is home. Other tools that read MQTT (Node-RED, openHAB, scripts) can
            use it too. Publishing sends no alerts: <strong>Watched</strong> is for that.
          </DialogDescription>
          <p className="rounded-md bg-muted px-3 py-2 text-xs">{mqttStatusText(status)}</p>

          <section className="space-y-2">
            <h3 className="font-medium">1. Connect lanlord to a broker</h3>
            <p className="text-muted-foreground">
              The broker is set in lanlord's configuration file (or its environment), not here. With Home Assistant, use its
              broker: the <strong>Mosquitto broker</strong> add-on, at Home Assistant's address, port 1883, with a Home
              Assistant user made for lanlord (Settings → People → Users).
            </p>
            <pre className="overflow-x-auto rounded-md bg-muted p-3 font-mono text-xs">{`[mqtt]
  host = "homeassistant.lan"
  username = "lanlord"
  password = "…"            # or LANLORD_MQTT__PASSWORD
  # tls = true              # usually with port = 8883
  # ca_file = "/etc/lanlord/ca.pem"
  # public_url = "http://lanlord.lan:8686"   # links back to lanlord`}</pre>
            <p className="text-muted-foreground">
              The same as environment variables: <code>LANLORD_MQTT__HOST</code>, <code>LANLORD_MQTT__USERNAME</code>,{" "}
              <code>LANLORD_MQTT__PASSWORD</code>, … Restart lanlord after changing them.
            </p>
          </section>

          <section className="space-y-2">
            <h3 className="font-medium">2. Choose the devices</h3>
            <p className="text-muted-foreground">
              Edit a device (a phone, say) and tick <strong>Publish to MQTT</strong>. Phones with private MACs: lanlord keeps
              publishing the same device after a merge, so set up <strong>Auto-merge</strong> on its page too, or the phone looks
              away while it is under a new MAC.
            </p>
          </section>

          <section className="space-y-2">
            <h3 className="font-medium">3. In Home Assistant</h3>
            <ol className="list-decimal space-y-1.5 pl-5 text-muted-foreground">
              <li>
                Add the <strong>MQTT</strong> integration if it is not there yet (Settings → Devices &amp; services; it is offered
                on its own once the Mosquitto add-on runs).
              </li>
              <li>
                Each published device shows up under the MQTT integration as a device with a tracker entity named after it,
                such as <code>device_tracker.sams_iphone</code>: <em>Home</em> while it is online, <em>Away</em> while it is
                not.
              </li>
              <li>
                To see who is home, open Settings → People, pick the person and add the tracker under{" "}
                <strong>Track devices</strong>. It can be combined with the Companion app's GPS tracker.
              </li>
            </ol>
          </section>

          <section className="space-y-2">
            <h3 className="font-medium">Good to know</h3>
            <ul className="list-disc space-y-1.5 pl-5 text-muted-foreground">
              <li>
                A phone shows as home within seconds of joining Wi-Fi.{" "}
                {awayMinutes != null
                  ? `It shows as away about ${awayMinutes} minutes after it leaves (offline after ${settings!.offline_after_sweeps} missed scans, one every ${Math.round(settings!.scan_interval_secs / 60)} minutes): phones put Wi-Fi to sleep, so a shorter wait would mean false "away"s.`
                  : "It shows as away after the scans it misses mark it offline."}
              </li>
              <li>While lanlord is not running, its devices show as unavailable.</li>
              <li>Unticking Publish to MQTT, or deleting or merging away the device, removes it from Home Assistant.</li>
              <li>
                Without Home Assistant, set <code>discovery = false</code>. Topics (retained):{" "}
                <code>{prefix}/device/&lt;id&gt;/state</code> (<code>online</code> / <code>offline</code>),{" "}
                <code>{prefix}/device/&lt;id&gt;/attributes</code> (JSON: name, IPs, MACs, vendor, last seen) and{" "}
                <code>{prefix}/status</code> (lanlord itself).
              </li>
            </ul>
          </section>
        </DialogBody>
      </DialogContent>
    </Dialog>
  );
}
