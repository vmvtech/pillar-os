/**
 * mesh-rtc-lan.mjs — The ONE browser-safe module that constructs a real WebRTC
 * peer connection for Pillar Wi-Fi / LAN Mesh (`docs/PILLAR-MESH-PLAN.md` §5, §11;
 * RedTeam §11.1 condition 1).
 *
 * Uses an AST-literal `{ iceServers: [] }` (zero STUN/TURN servers: host/mDNS LAN
 * candidates only, so zero public-IP leak to third parties and links survive when
 * the Wi-Fi router's WAN cable is unplugged). Wraps the native peer connection and
 * data channels in small projecting closures so raw DOM events never escape.
 */

const PC_EVENTS = ["icegatheringstatechange", "datachannel", "connectionstatechange"];
const CHANNEL_EVENTS = ["open", "message", "close", "error"];

function findBinding(bound, type, l) {
  return bound.findIndex((b) => b.type === type && b.l === l);
}

export function isWebRtcLanSupported() {
  return typeof RTCPeerConnection === "function";
}

export function createLanPeerConnection() {
  if (typeof RTCPeerConnection !== "function") {
    throw new Error("MESH_WEBRTC_UNAVAILABLE: RTCPeerConnection is not available in this runtime");
  }
  const pc = new RTCPeerConnection({ iceServers: [] });

  const wrapChannel = (ch) => {
    const bound = [];
    return {
      get readyState() {
        return ch.readyState;
      },
      get binaryType() {
        return ch.binaryType;
      },
      set binaryType(v) {
        if (v === "arraybuffer" || v === "blob") ch.binaryType = v;
      },
      get bufferedAmount() {
        return ch.bufferedAmount;
      },
      get label() {
        return ch.label;
      },
      send(data) {
        ch.send(data);
      },
      close() {
        ch.close();
      },
      addEventListener(type, l) {
        if (!CHANNEL_EVENTS.includes(type) || findBinding(bound, type, l) >= 0) return;
        const f = (ev) => l(type === "message" ? { data: ev.data } : {});
        bound.push({ type, l, f });
        ch.addEventListener(type, f);
      },
      removeEventListener(type, l) {
        const i = findBinding(bound, type, l);
        if (i < 0) return;
        const [{ f }] = bound.splice(i, 1);
        ch.removeEventListener(type, f);
      },
    };
  };

  const bound = [];

  return {
    createDataChannel(label, init) {
      return wrapChannel(pc.createDataChannel(label, { ordered: init?.ordered === true }));
    },
    async createOffer() {
      const d = await pc.createOffer();
      return { type: d.type, sdp: d.sdp };
    },
    async createAnswer() {
      const d = await pc.createAnswer();
      return { type: d.type, sdp: d.sdp };
    },
    setLocalDescription(d) {
      return pc.setLocalDescription({ type: d.type, sdp: d.sdp });
    },
    setRemoteDescription(d) {
      return pc.setRemoteDescription({ type: d.type, sdp: d.sdp });
    },
    get localDescription() {
      const d = pc.localDescription;
      return d ? { type: d.type, sdp: d.sdp } : null;
    },
    get iceGatheringState() {
      return pc.iceGatheringState;
    },
    get connectionState() {
      return pc.connectionState;
    },
    addEventListener(type, l) {
      if (!PC_EVENTS.includes(type) || findBinding(bound, type, l) >= 0) return;
      const f = (ev) => {
        if (type !== "datachannel") {
          l({});
          return;
        }
        const channel = ev && typeof ev === "object" ? ev.channel : null;
        l(channel ? { channel: wrapChannel(channel) } : {});
      };
      bound.push({ type, l, f });
      pc.addEventListener(type, f);
    },
    removeEventListener(type, l) {
      const i = findBinding(bound, type, l);
      if (i < 0) return;
      const [{ f }] = bound.splice(i, 1);
      pc.removeEventListener(type, f);
    },
    close() {
      pc.close();
    },
  };
}
