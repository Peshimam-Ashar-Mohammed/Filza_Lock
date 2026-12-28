package com.filza.lock.ipc;

import java.util.List;

/**
 * Abstraction for communicating with the persistent FilzaLock Windows Protection Service.
 */
public interface ProtectionServiceClient {
    ServiceStatus queryStatus();

    boolean ping();

    boolean syncItemState(ServiceTransitionRecord record);

    boolean removeItemState(String itemId);

    List<ServiceTransitionRecord> listTrackedItems();

    ServiceStatus verifyState();

    String getDiagnostic();
}
