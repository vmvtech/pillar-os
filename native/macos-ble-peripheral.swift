import CoreBluetooth
import Foundation

private func emitJson(_ dict: [String: Any]) {
  guard let data = try? JSONSerialization.data(withJSONObject: dict, options: []),
        let line = String(data: data, encoding: .utf8) else {
    return
  }
  FileHandle.standardOutput.write(Data((line + "\n").utf8))
}

private func mapManagerState(_ state: CBManagerState) -> String {
  switch state {
  case .poweredOn: return "poweredOn"
  case .poweredOff: return "poweredOff"
  case .unauthorized: return "unauthorized"
  case .unsupported: return "unsupported"
  case .resetting: return "resetting"
  case .unknown: return "resetting"
  @unknown default: return "unsupported"
  }
}

private func mapAuthorization(_ auth: CBManagerAuthorization) -> String {
  switch auth {
  case .allowedAlways: return "allowedAlways"
  case .denied: return "denied"
  case .restricted: return "restricted"
  case .notDetermined: return "notDetermined"
  @unknown default: return "unknown"
  }
}

final class ProbeDelegate: NSObject, CBPeripheralManagerDelegate {
  var done = false
  func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
    if done || peripheral.state == .unknown { return }
    done = true
    emitJson([
      "ok": true,
      "mode": "probe",
      "state": mapManagerState(peripheral.state),
      "authorization": mapAuthorization(CBManager.authorization),
    ])
    exit(0)
  }
}

final class PillarBlePeripheralBridge: NSObject, CBPeripheralManagerDelegate {
  let queue = DispatchQueue(label: "org.uuaid.pillar-os.ble-peripheral")
  var manager: CBPeripheralManager!
  var serviceUuid = CBUUID(string: "46F5640B-CDF5-4916-81C3-FEDB4F38F014")
  var characteristicUuid = CBUUID(string: "51B9AC7A-B519-4652-B00F-8BE57526A1FC")
  var maxLinks = 8
  var maxQueuePerLink = 64
  var defaultMtuCap = 180
  var wantRunning = false
  var serviceAdded = false
  var characteristic: CBMutableCharacteristic?

  var centralByLinkId: [String: CBCentral] = [:]
  var linkIdByCentralId: [UUID: String] = [:]
  var mtuByLinkId: [String: Int] = [:]
  var txQueueByLinkId: [String: [Data]] = [:]
  var pendingStartReqId: Any?

  override init() {
    super.init()
    manager = CBPeripheralManager(delegate: self, queue: nil, options: [
      CBPeripheralManagerOptionShowPowerAlertKey: false,
    ])
  }

  private func currentStateString() -> String {
    return mapManagerState(manager.state)
  }

  private func setupGattAndAdvertiseIfReady() {
    guard wantRunning else { return }
    let st = manager.state
    if st == .unknown { return }
    if st != .poweredOn {
      if let reqId = pendingStartReqId {
        pendingStartReqId = nil
        emitJson(["reply": reqId, "ok": true, "state": mapManagerState(st), "authorization": mapAuthorization(CBManager.authorization)])
      }
      return
    }
    if !serviceAdded {
      let ch = CBMutableCharacteristic(
        type: characteristicUuid,
        properties: [.read, .write, .writeWithoutResponse, .notify],
        value: nil,
        permissions: [.readable, .writeable]
      )
      let svc = CBMutableService(type: serviceUuid, primary: true)
      svc.characteristics = [ch]
      characteristic = ch
      serviceAdded = true
      manager.add(svc)
      return
    }
    if !manager.isAdvertising {
      manager.startAdvertising([
        CBAdvertisementDataServiceUUIDsKey: [serviceUuid],
        CBAdvertisementDataLocalNameKey: "PillarOS",
      ])
    } else if let reqId = pendingStartReqId {
      pendingStartReqId = nil
      emitJson(["reply": reqId, "ok": true, "state": "poweredOn", "advertising": true])
    }
  }

  func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
    let st = mapManagerState(peripheral.state)
    emitJson([
      "ev": "state",
      "state": st,
      "authorization": mapAuthorization(CBManager.authorization),
    ])
    if peripheral.state != .poweredOn {
      tearDownAllLinks(reason: st)
      serviceAdded = false
      characteristic = nil
    }
    setupGattAndAdvertiseIfReady()
  }

  func peripheralManager(_ peripheral: CBPeripheralManager, didAdd service: CBService, error: Error?) {
    if let error = error {
      if let reqId = pendingStartReqId {
        pendingStartReqId = nil
        emitJson(["reply": reqId, "ok": false, "error": "GATT_SERVICE_ADD_FAILED: \(error.localizedDescription)"])
      }
      return
    }
    peripheral.startAdvertising([
      CBAdvertisementDataServiceUUIDsKey: [serviceUuid],
      CBAdvertisementDataLocalNameKey: "PillarOS",
    ])
  }

  func peripheralManagerDidStartAdvertising(_ peripheral: CBPeripheralManager, error: Error?) {
    if let error = error {
      emitJson(["ev": "advertising", "ok": false, "error": error.localizedDescription])
      if let reqId = pendingStartReqId {
        pendingStartReqId = nil
        emitJson(["reply": reqId, "ok": false, "error": "BLE_ADVERTISE_FAILED: \(error.localizedDescription)"])
      }
      return
    }
    emitJson(["ev": "advertising", "ok": true, "serviceUuid": serviceUuid.uuidString.lowercased()])
    if let reqId = pendingStartReqId {
      pendingStartReqId = nil
      emitJson(["reply": reqId, "ok": true, "state": "poweredOn", "advertising": true])
    }
  }

  private func ensureLink(for central: CBCentral) -> String? {
    if let existing = linkIdByCentralId[central.identifier] {
      return existing
    }
    if centralByLinkId.count >= maxLinks {
      return nil
    }
    let linkId = UUID().uuidString.lowercased()
    let rawMtu = central.maximumUpdateValueLength > 0 ? central.maximumUpdateValueLength : 180
    let clampedMtu = max(20, min(defaultMtuCap, min(514, rawMtu)))
    centralByLinkId[linkId] = central
    linkIdByCentralId[central.identifier] = linkId
    mtuByLinkId[linkId] = clampedMtu
    txQueueByLinkId[linkId] = []
    emitJson([
      "ev": "linkOpen",
      "linkId": linkId,
      "mtu": clampedMtu,
      "role": "peripheral",
    ])
    return linkId
  }

  private func closeLink(_ linkId: String, reason: String) {
    guard let central = centralByLinkId.removeValue(forKey: linkId) else { return }
    linkIdByCentralId.removeValue(forKey: central.identifier)
    mtuByLinkId.removeValue(forKey: linkId)
    txQueueByLinkId.removeValue(forKey: linkId)
    emitJson(["ev": "linkClosed", "linkId": linkId, "reason": reason])
  }

  private func tearDownAllLinks(reason: String) {
    for linkId in Array(centralByLinkId.keys) {
      closeLink(linkId, reason: reason)
    }
  }

  func peripheralManager(_ peripheral: CBPeripheralManager, central: CBCentral, didSubscribeTo characteristic: CBCharacteristic) {
    guard wantRunning else { return }
    _ = ensureLink(for: central)
  }

  func peripheralManager(_ peripheral: CBPeripheralManager, central: CBCentral, didUnsubscribeFrom characteristic: CBCharacteristic) {
    if let linkId = linkIdByCentralId[central.identifier] {
      closeLink(linkId, reason: "unsubscribed")
    }
  }

  func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveRead request: CBATTRequest) {
    request.value = Data()
    peripheral.respond(to: request, withResult: .success)
  }

  func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveWrite requests: [CBATTRequest]) {
    guard wantRunning, !requests.isEmpty else {
      if let first = requests.first {
        peripheral.respond(to: first, withResult: .requestNotSupported)
      }
      return
    }
    for req in requests {
      guard req.characteristic.uuid == characteristicUuid else { continue }
      guard let linkId = ensureLink(for: req.central) else { continue }
      let mtu = mtuByLinkId[linkId] ?? defaultMtuCap
      if let val = req.value, !val.isEmpty, val.count <= mtu {
        emitJson([
          "ev": "packet",
          "linkId": linkId,
          "data": val.base64EncodedString(),
        ])
      }
    }
    peripheral.respond(to: requests[0], withResult: .success)
  }

  private func drainTxQueues() {
    guard wantRunning, let ch = characteristic else { return }
    for linkId in Array(txQueueByLinkId.keys) {
      guard let central = centralByLinkId[linkId] else {
        txQueueByLinkId.removeValue(forKey: linkId)
        continue
      }
      while var q = txQueueByLinkId[linkId], !q.isEmpty {
        let next = q[0]
        let sent = manager.updateValue(next, for: ch, onSubscribedCentrals: [central])
        if sent {
          q.removeFirst()
          txQueueByLinkId[linkId] = q
        } else {
          return
        }
      }
    }
  }

  func peripheralManagerIsReady(toUpdateSubscribers peripheral: CBPeripheralManager) {
    drainTxQueues()
  }

  func handleCommand(_ obj: [String: Any]) {
    let cmd = obj["cmd"] as? String ?? ""
    let reqId = obj["id"] ?? NSNull()
    switch cmd {
    case "start":
      if let s = obj["serviceUuid"] as? String, !s.isEmpty {
        serviceUuid = CBUUID(string: s)
      }
      if let c = obj["characteristicUuid"] as? String, !c.isEmpty {
        characteristicUuid = CBUUID(string: c)
      }
      if let m = obj["maxLinks"] as? Int, m > 0 {
        maxLinks = m
      }
      if let mtuCap = obj["mtu"] as? Int, mtuCap >= 20 {
        defaultMtuCap = min(514, mtuCap)
      }
      wantRunning = true
      pendingStartReqId = reqId
      setupGattAndAdvertiseIfReady()
    case "stop":
      wantRunning = false
      pendingStartReqId = nil
      if manager.isAdvertising {
        manager.stopAdvertising()
      }
      manager.removeAllServices()
      serviceAdded = false
      characteristic = nil
      tearDownAllLinks(reason: "stopped")
      emitJson(["reply": reqId, "ok": true])
    case "send":
      guard wantRunning,
            let linkId = obj["linkId"] as? String,
            let b64 = obj["data"] as? String,
            let raw = Data(base64Encoded: b64),
            centralByLinkId[linkId] != nil else {
        emitJson(["reply": reqId, "ok": false, "error": "BLE_LINK_NOT_FOUND"])
        return
      }
      let mtu = mtuByLinkId[linkId] ?? defaultMtuCap
      if raw.count > mtu {
        emitJson(["reply": reqId, "ok": false, "error": "BLE_PACKET_OVERSIZE"])
        return
      }
      var q = txQueueByLinkId[linkId] ?? []
      if q.count >= maxQueuePerLink {
        emitJson(["reply": reqId, "ok": false, "error": "BLE_QUEUE_FULL"])
        return
      }
      q.append(raw)
      txQueueByLinkId[linkId] = q
      drainTxQueues()
      emitJson(["reply": reqId, "ok": true])
    case "close":
      if let linkId = obj["linkId"] as? String {
        closeLink(linkId, reason: "closed")
      }
      emitJson(["reply": reqId, "ok": true])
    default:
      emitJson(["reply": reqId, "ok": false, "error": "UNKNOWN_CMD"])
    }
  }
}

let args = CommandLine.arguments
if args.contains("--probe") {
  let delegate = ProbeDelegate()
  let mgr = CBPeripheralManager(delegate: delegate, queue: nil, options: [
    CBPeripheralManagerOptionShowPowerAlertKey: false,
  ])
  _ = mgr
  DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) {
    if !delegate.done {
      emitJson([
        "ok": true,
        "mode": "probe",
        "state": mapManagerState(mgr.state),
        "authorization": mapAuthorization(CBManager.authorization),
        "timedOutWaitingForKnownState": mgr.state == .unknown,
      ])
      exit(0)
    }
  }
  RunLoop.main.run()
} else {
  let bridge = PillarBlePeripheralBridge()
  DispatchQueue.global(qos: .userInitiated).async {
    while let line = readLine(strippingNewline: true) {
      if line.isEmpty { continue }
      guard let data = line.data(using: .utf8),
            let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
        continue
      }
      DispatchQueue.main.async {
        bridge.handleCommand(obj)
      }
    }
    DispatchQueue.main.async {
      if bridge.manager.isAdvertising {
        bridge.manager.stopAdvertising()
      }
      exit(0)
    }
  }
  RunLoop.main.run()
}
