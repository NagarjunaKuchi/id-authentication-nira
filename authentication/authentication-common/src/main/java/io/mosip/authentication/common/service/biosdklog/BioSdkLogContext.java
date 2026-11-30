package io.mosip.authentication.common.service.biosdklog;

import java.util.concurrent.atomic.AtomicBoolean;

import io.mosip.authentication.common.service.payloadlog.DecryptedPayloadLogContext;

/**
 * Holder for one Bio SDK call in flight. It points at the payload-log context
 * of the HTTP request the call belongs to, where the finished request and
 * response entries are attached.
 */
public final class BioSdkLogContext {

	private final DecryptedPayloadLogContext parent;
	private final int seq;
	private final String modality;
	private final long startNanos;
	private final AtomicBoolean completed = new AtomicBoolean(false);

	BioSdkLogContext(DecryptedPayloadLogContext parent, int seq, String modality, long startNanos) {
		this.parent = parent;
		this.seq = seq;
		this.modality = modality;
		this.startNanos = startNanos;
	}

	DecryptedPayloadLogContext getParent() {
		return parent;
	}

	int getSeq() {
		return seq;
	}

	String getModality() {
		return modality;
	}

	long getStartNanos() {
		return startNanos;
	}

	/** True only for the first caller, so each call is recorded once. */
	boolean markCompleted() {
		return completed.compareAndSet(false, true);
	}
}
