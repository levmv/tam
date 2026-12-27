import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import {QuickToggle, SystemIndicator} from 'resource:///org/gnome/shell/ui/quickSettings.js';

const tam = '/usr/local/bin/tam';
const refreshInterval = 2;
const dnsSubtitles = new Map([
    ['ready', 'Connected'],
    ['pending', 'Checking DNS…'],
    ['manual', 'Manual DNS'],
    ['disabled', 'DNS management off'],
]);

async function vpnCommand(action) {
    const proc = Gio.Subprocess.new(
        [tam, 'vpn', action, '--json'],
        Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE);
    const [stdout, stderr] = await new Promise((resolve, reject) => {
        proc.communicate_utf8_async(null, null, (process, result) => {
            try {
                const [, out, err] = process.communicate_utf8_finish(result);
                resolve([out, err]);
            } catch (error) {
                reject(error);
            }
        });
    });
    let reply;
    try {
        reply = JSON.parse(stdout);
    } catch {
        throw new Error(stderr.trim() || 'Unable to read the tam response.');
    }
    if (!proc.get_successful() || reply?.error)
        throw new Error(reply?.error?.message || stderr.trim() || 'The tam command failed.');
    if (reply?.schema_version !== 1)
        throw new Error('Unsupported tam response.');
    return reply;
}

class VPNButton {
    constructor(menu) {
        this.item = new QuickToggle({
            title: 'tam VPN',
            subtitle: 'Checking…',
            iconName: 'network-vpn-symbolic',
            toggleMode: true,
            reactive: false,
        });
        this._status = null;
        this._reading = null;
        this._changing = false;
        this._timer = 0;
        this._menu = menu;
        this._menuSignal = menu.connect('open-state-changed', (_menu, open) => {
            this._watchMenu(open);
        });
        this.item.connect('clicked', () => this._toggle());
        this._watchMenu(menu.isOpen);
    }

    destroy() {
        this._watchMenu(false);
        this._menu.disconnect(this._menuSignal);
        this.item.destroy();
        this.item = null;
    }

    _watchMenu(open) {
        if (this._timer) {
            GLib.Source.remove(this._timer);
            this._timer = 0;
        }
        if (open) {
            if (!this._changing)
                this._refresh();
            this._timer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, refreshInterval, () => {
                if (!this._changing)
                    this._refresh();
                return GLib.SOURCE_CONTINUE;
            });
        }
    }

    _refresh() {
        this._reading ??= this._readStatus();
        return this._reading;
    }

    async _readStatus() {
        try {
            const {status} = await vpnCommand('status');
            this._status = typeof status?.vpn?.on === 'boolean' ? status : null;
        } catch {
            this._status = null;
        } finally {
            this._reading = null;
            this._render();
        }
    }

    async _toggle() {
        // QuickToggle updates checked on click. The daemon owns that state.
        this._render();
        if (!this.item || this._changing || !this._status)
            return;
        this._changing = true;
        this._render();
        try {
            await this._reading;
            if (this.item && this._status)
                await vpnCommand(this._status.vpn.on ? 'off' : 'on');
        } catch (error) {
            if (this.item)
                Main.notifyError('tam VPN', error.message);
        } finally {
            if (this.item)
                await this._refresh();
            this._changing = false;
            this._render();
        }
    }

    _render() {
        if (!this.item)
            return;
        const vpn = this._status?.vpn;
        this.item.checked = vpn?.on ?? false;
        this.item.reactive = !!vpn && !this._changing;
        if (this._changing || vpn?.applying)
            this.item.subtitle = 'Applying…';
        else if (!vpn)
            this.item.subtitle = 'Unavailable';
        else if (!vpn.on)
            this.item.subtitle = '';
        else if (vpn.exit?.state === 'connecting')
            this.item.subtitle = 'Connecting…';
        else if (vpn.exit?.state === 'unconfirmed')
            this.item.subtitle = 'Exit unconfirmed';
        else if (vpn.exit?.state !== 'reachable')
            this.item.subtitle = 'Exit unavailable';
        else if (this._status.issues?.some(issue => issue.component === 'dns'))
            this.item.subtitle = 'Check DNS';
        else
            this.item.subtitle = dnsSubtitles.get(this._status.system_dns) ?? 'Check DNS';
    }
}

export default class TamVPNExtension extends Extension {
    enable() {
        const quickSettings = Main.panel.statusArea.quickSettings;
        this._button = new VPNButton(quickSettings.menu);
        this._indicator = new SystemIndicator();
        this._indicator.quickSettingsItems.push(this._button.item);
        quickSettings.addExternalIndicator(this._indicator);
    }

    disable() {
        this._button.destroy();
        this._indicator.destroy();
        this._button = null;
        this._indicator = null;
    }
}
