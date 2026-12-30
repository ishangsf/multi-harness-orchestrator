import { App, applyDocumentTheme, applyHostStyleVariables } from '@modelcontextprotocol/ext-apps';
import { z } from 'zod';

const app = new App({ name: 'Multi-Harness Orchestrator', version: '1.10.0' }, {});
let connected = false;
let connectPromise: Promise<void> | null = null;
let onReadyCallback: (() => void) | null = null;

app.ontoolresult = (_result: any) => {
  if (onReadyCallback) onReadyCallback();
};

app.onhostcontextchanged = (ctx: any) => {
  if (ctx?.theme) applyDocumentTheme(ctx.theme);
  if (ctx?.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
};

async function ensureConnected(): Promise<void> {
  if (connected) return;
  if (!connectPromise) {
    connectPromise = app.connect().then(() => {
      connected = true;
      const ctx = app.getHostContext();
      if (ctx?.theme) applyDocumentTheme(ctx.theme);
      if (ctx?.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
      const addRepoBtn = document.getElementById('btn-add-repo');
      if (addRepoBtn && Boolean((app.getHostCapabilities() as any)?.message)) {
        addRepoBtn.style.display = '';
      }
    });
  }
  await connectPromise;
}

(window as any).__mhoBridge = {
  init(onReady: () => void) {
    onReadyCallback = onReady;
    return ensureConnected();
  },
  canSendMessage() {
    if (!connected) return false;
    return Boolean((app.getHostCapabilities() as any)?.message);
  },
  async sendMessage(text: string) {
    await ensureConnected();
    if (!(app.getHostCapabilities() as any)?.message) {
      throw new Error('当前视图不支持发送对话消息（请从侧边栏对话面板打开）');
    }
    await app.sendMessage({
      role: 'user',
      content: [{ type: 'text', text }],
    });
  },
  async openFileInPane(absPath: string) {
    await ensureConnected();
    const norm = absPath.replace(/\\/g, '/').replace(/^\/+/, '');
    const uri = 'file:///' + norm;
    try {
      const res: any = await app.request(
        {
          method: 'com.google.antigravity/toggle-aux-pane',
          params: { tabType: 'fileView', uri },
        },
        z.object({ isError: z.boolean().optional() }).passthrough(),
      );
      if (res?.isError) {
        throw new Error('当前视图不支持侧栏打开文件');
      }
    } catch (err: any) {
      throw new Error(err?.message || '侧栏打开文件失败');
    }
  },
  async callApi(path: string, method = 'GET', body: any = null) {
    await ensureConnected();
    const args: Record<string, any> = { method, path };
    if (body !== null && body !== undefined) args.body = body;
    const res: any = await app.callServerTool({
      name: 'mho_proxy',
      arguments: args,
    });
    if (res?.isError) {
      const errMsg = res?.structuredContent?.error || res?.content?.[0]?.text || 'MCP tool error';
      throw new Error(String(errMsg));
    }
    return res?.structuredContent?.data ?? {};
  },
};
