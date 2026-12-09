import { Info } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";

/** An info button that opens how to give a phone or tablet a name of its own, so that it sends it on the network. */
export function PhoneNamingHelp() {
  return (
    <Dialog>
      <DialogTrigger
        render={
          <Button variant="ghost" size="icon-sm" aria-label="How to name phones and tablets" title="How to name phones and tablets" />
        }
      >
        <Info />
      </DialogTrigger>
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>Naming phones and tablets</DialogTitle>
        </DialogHeader>

        <DialogBody>
          <DialogDescription>
            Phones send their own device name when they join Wi-Fi (as the DHCP host name, and on Apple devices also over
            Bonjour), so a name given on the phone shows up in lanlord, in the router's client list, in merge suggestions and
            in auto-merge. Out of the box most phones send a generic name like <em>iPhone</em> or <em>Galaxy-S23</em>, which
            lanlord cannot tell apart.
          </DialogDescription>
          <section className="space-y-2">
            <h3 className="font-medium">iPhone and iPad</h3>
            <ol className="list-decimal space-y-1.5 pl-5 text-muted-foreground">
              <li>
                Open Settings → General → About → Name, type a name (e.g. <code>Alex iPhone</code>) and tap Done.
              </li>
              <li>
                Turn Wi-Fi off and on again (or wait for the next DHCP renewal) so the phone sends the new name. Spaces become
                dashes and apostrophes are dropped, so <code>Alex's iPhone</code> arrives as <code>Alexs-iPhone</code>.
              </li>
              <li>
                Optional: under Settings → Wi-Fi → ⓘ next to your network → Private Wi-Fi Address, choose <strong>Fixed</strong>{" "}
                (iOS 18) rather than <strong>Rotating</strong>, so the phone keeps one MAC on your network instead of showing up
                as a new device every so often. Turning the setting off uses the phone's real MAC.
              </li>
            </ol>
          </section>

          <section className="space-y-2">
            <h3 className="font-medium">Android</h3>
            <p className="text-muted-foreground">The menus differ between makers and versions; these are the usual places.</p>
            <ol className="list-decimal space-y-1.5 pl-5 text-muted-foreground">
              <li>
                Set the device name:
                <ul className="mt-1 list-disc space-y-1 pl-5">
                  <li>Pixel and most others: Settings → About phone → Device name.</li>
                  <li>Samsung: Settings → About phone → Edit (next to the name).</li>
                </ul>
              </li>
              <li>
                Make sure the phone sends it (Android 13 and later): Settings → Network &amp; internet → Internet (Samsung:
                Settings → Connections → Wi-Fi), tap the gear next to your network, and turn on <strong>Send device name</strong>{" "}
                (under Privacy or View more, where present).
              </li>
              <li>Forget and rejoin the network, or turn Wi-Fi off and on, so the new name is sent.</li>
              <li>
                Optional: on the same network screen, set <strong>Privacy</strong> / <strong>MAC address type</strong> to{" "}
                <strong>Use device MAC</strong> (Samsung: <strong>Phone MAC</strong>) if you want the phone to keep one MAC on
                your network. Leaving it randomized is fine; lanlord will suggest merges by name.
              </li>
            </ol>
            <p className="text-muted-foreground">
              Older Android versions, and some makers' builds, send <code>android-…</code> or no name at all whatever you set.
              For those, give the device a name in lanlord instead; a name you set there always wins over the one the phone
              sends.
            </p>
          </section>
        </DialogBody>
      </DialogContent>
    </Dialog>
  );
}
