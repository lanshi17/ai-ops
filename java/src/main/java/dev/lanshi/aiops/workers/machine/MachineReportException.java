package dev.lanshi.aiops.workers.machine;

/**
 * Machine-side heartbeat/report client validation or transport failure.
 */
public final class MachineReportException extends RuntimeException {

    public MachineReportException(String message) {
        super(message);
    }

    public MachineReportException(String message, Throwable cause) {
        super(message, cause);
    }
}
