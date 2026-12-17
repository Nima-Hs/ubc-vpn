import {
    type ActionKind,
    describe,
    describeActionError,
    loginAnnouncement,
    loginHasScreen,
    NO_NETWORKS,
    PASSWORD_NOT_SAVED,
} from "@shared/copy";
import { needsSubnets } from "@shared/profiles";
import { Plus } from "lucide-react";
import { useEffect, useRef } from "react";
import { DuoSwitcher } from "@/components/duo-switcher";
import { ProfileSwitcher } from "@/components/profile-switcher";
import { TunnelSwitch, useTunnelOutcomeText } from "@/components/tunnel-choice";
import { TunnelDetails } from "@/components/tunnel-details";
import { TunnelDiagram } from "@/components/tunnel-diagram";
import { Button } from "@/components/ui/button";
import { Panel } from "@/components/ui/panel";
import { StatusIndicator } from "@/components/ui/status-indicator";
import { Heading, Text } from "@/components/ui/text";
import { UpdateNotices } from "@/components/update-notices";
import { cn } from "@/lib/cn";
import { show } from "@/lib/navigation";
import { useLoginMethod, useProfiles } from "@/lib/profiles";
import { api, useSnapshot } from "@/lib/store";
import { useUpdates } from "@/lib/updates";
import { LoginView } from "./login-view";

const run: Record<ActionKind, () => Promise<void>> = {
    connect: () => api.connect(),
    disconnect: () => api.disconnect(),
    retry: () => api.retry(),
};

/** The app's first screen: where the connection stands, and one thing to do about it. */
export function ConnectionView() {
    const { state, notice, login, tunnel: tunnelStatus } = useSnapshot();
    const copy = describe(state, tunnelStatus);
    const outcomeText = useTunnelOutcomeText();
    const { action } = copy;
    const tunnel =
        state.link === "ready" && state.conn.state === "connected" ? state.conn.tunnel : null;
    const noticeCopy = notice === null ? null : describeActionError(notice);
    const loggingIn = loginHasScreen(state, login);
    const passwordNotSaved = login.phase === "idle" && login.passwordNotSaved === true;
    const method = useLoginMethod();
    const updates = useUpdates();
    // A profile with no subnets yet, as a new install has: Connect waits
    // for them, and the screen says how to add them. Not a failure.
    const { held } = useProfiles();
    const waitsForNetworks =
        action?.kind === "connect" && held.state === "ready" && needsSubnets(held.view);
    const title = waitsForNetworks ? NO_NETWORKS.title : copy.title;
    const body = waitsForNetworks ? NO_NETWORKS.body : copy.body;

    // When a login ends, the keyboard goes back to the one button, so the
    // next key press does something and focus is never left on nothing.
    const actionButton = useRef<HTMLButtonElement>(null);
    const wasLoggingIn = useRef(false);
    useEffect(() => {
        if (wasLoggingIn.current && !loggingIn) {
            actionButton.current?.focus();
        }
        wasLoggingIn.current = loggingIn;
    }, [loggingIn]);

    if (loggingIn && login.phase !== "idle") {
        return (
            <main className="scroll-region flex min-h-0 flex-1 flex-col gap-4 px-5 pt-2 pb-5">
                <TunnelDiagram
                    tone={login.phase === "failed" ? "problem" : "busy"}
                    mode={copy.mode}
                    className="shrink-0"
                />
                <UpdateNotices view={updates} />
                <LoginView login={login} />
                {/* Read out, politely, as the login moves on. */}
                <p role="status" className="sr-only">
                    {loginAnnouncement(login, method)}
                </p>
            </main>
        );
    }

    return (
        // A little closer than other screens: at the default size the
        // details must still show their first rows whole, in either mode,
        // with the main button in view.
        <main className="scroll-region flex min-h-0 flex-1 flex-col gap-4 px-5 pt-2 pb-5">
            <TunnelDiagram
                tone={copy.tone}
                mode={copy.mode}
                held={tunnel !== null && tunnelStatus.switching !== null}
                className="shrink-0"
            />

            {/* The words change the instant the state does; only their arrival is animated. */}
            <section key={title} className="flex shrink-0 animate-arrive flex-col gap-2">
                <div className="flex items-center gap-3">
                    <StatusIndicator tone={copy.tone} size="lg" />
                    <Heading>{title}</Heading>
                </div>
                <Text tone="secondary">{body}</Text>
                {/* The one step left: where the networks are added. */}
                {waitsForNetworks && (
                    <div className="flex pt-1">
                        <Button
                            size="sm"
                            icon={<Plus aria-hidden />}
                            onClick={() => show("routes")}
                        >
                            {NO_NETWORKS.action}
                        </Button>
                    </div>
                )}
            </section>

            {/* Split or full, for every profile: switched in place while connected. */}
            <TunnelSwitch />

            {/* Which profile Connect uses, when there is more than one. */}
            <ProfileSwitcher />

            {/* How that profile confirms the login with Duo, saved in it:
                offered where Connect is, and out of the way once connected. */}
            {action?.kind === "connect" && <DuoSwitcher />}

            {/* Read out, politely, whenever the state, the notice or a switch's outcome changes. */}
            <p role="status" className="sr-only">
                {title}. {body} {noticeCopy?.text} {passwordNotSaved && PASSWORD_NOT_SAVED}{" "}
                {outcomeText}
            </p>

            {/* With something in it, keeps a minimum height, so when the text is
                zoomed past what the window can hold, the screen scrolls and the
                button stays reachable. Empty, it takes only the room left over. */}
            <div
                className={cn(
                    "flex flex-1 flex-col",
                    (tunnel !== null || copy.detail !== undefined) && "min-h-16",
                )}
            >
                {tunnel !== null && <TunnelDetails tunnel={tunnel} />}
                {copy.detail !== undefined && (
                    <Panel tone="problem" scrollLabel="What the VPN service reported">
                        <Text size="label" tone="secondary">
                            The VPN service reported
                        </Text>
                        <Text selectable>{copy.detail}</Text>
                    </Panel>
                )}
            </div>

            {passwordNotSaved && (
                <Panel tone="attention" className="shrink-0">
                    <Text>{PASSWORD_NOT_SAVED}</Text>
                </Panel>
            )}

            <UpdateNotices view={updates} />

            {noticeCopy !== null && (
                <Panel tone="attention" className="shrink-0">
                    <Text>{noticeCopy.text}</Text>
                    {noticeCopy.detail !== undefined && (
                        <Text size="label" tone="secondary" selectable>
                            {noticeCopy.detail}
                        </Text>
                    )}
                </Panel>
            )}

            {action !== null && (
                <Button
                    ref={actionButton}
                    block
                    size="lg"
                    // Connect is the one filled button. Everything else is neutral.
                    variant={action.kind === "connect" ? "primary" : "secondary"}
                    loading={copy.working}
                    disabled={waitsForNetworks}
                    onClick={() => void run[action.kind]()}
                    className="shrink-0"
                >
                    {action.label}
                </Button>
            )}
            {/* Why Connect is not available yet: the same step the panel offers. */}
            {waitsForNetworks && (
                <div className="flex shrink-0 justify-center">
                    <Text size="label" tone="tertiary">
                        {NO_NETWORKS.connectHint}
                    </Text>
                </div>
            )}
        </main>
    );
}
