package org.jahia.modules.upa.mfa.extensions;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Runs one pass of a periodic task, so that what escapes it is logged. */
final class MfaGuardedRun {

    private static final Logger logger = LoggerFactory.getLogger(MfaGuardedRun.class);

    private MfaGuardedRun() {
    }

    /**
     * Runs {@code work} and logs anything that escapes it, with {@code what} in the line. Only a
     * {@link VirtualMachineError} (out of memory, stack overflow, an internal error) is thrown again:
     * the executor then stops the later runs. Any other error, such as a {@link LinkageError} while a
     * bundle restarts, ends this run only, and the next run tries again.
     */
    static void run(String what, Runnable work) {
        try {
            work.run();
        } catch (VirtualMachineError e) {
            logger.error("{}: the run failed and no later run starts", what, e);
            throw e;
        } catch (Throwable t) {
            logger.error("{}: the run failed; the next run tries again", what, t);
        }
    }
}
