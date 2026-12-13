package ua.kpi.comsys.streams;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.stream.Gatherer;
import java.util.stream.Stream;

public class SecurityLogAnalyzer {
    public Optional<SecurityLog> findFirstCriticalEvent(Stream<SecurityLog> stream) {
        requireArgument(stream, "stream");
        return stream.sequential()
                .filter(log -> "CRITICAL".equals(log.severityLevel()))
                .findFirst();
    }

    public List<SecurityLog> getLogsBeforeDeadline(Stream<SecurityLog> stream,
                                                   LocalDateTime deadline) {
        requireArgument(stream, "stream");
        requireArgument(deadline, "deadline");
        return stream.sequential()
                .takeWhile(log -> log.timestamp().isBefore(deadline))
                .toList();
    }

    public List<String> detectIpBursts(Stream<SecurityLog> stream, int burstThreshold,
                                       int maxIpsToReport) {
        requireArgument(stream, "stream");
        if (burstThreshold <= 0 || maxIpsToReport <= 0) {
            throw new IllegalArgumentException("burstThreshold and maxIpsToReport must be positive");
        }

        Gatherer<SecurityLog, BurstState, String> bursts = Gatherer.ofSequential(
                BurstState::new,
                (state, log, downstream) -> {
                    String ip = log.ipAddress();
                    if (!ip.equals(state.ip)) {
                        state.ip = ip;
                        state.length = 0;
                    }
                    if (state.length < burstThreshold) {
                        state.length++;
                        if (state.length == burstThreshold) {
                            return downstream.push(ip);
                        }
                    }
                    return true;
                });

        return stream.sequential().gather(bursts).limit(maxIpsToReport).toList();
    }

    private static void requireArgument(Object value, String name) {
        if (value == null) {
            throw new IllegalArgumentException(name + " cannot be null");
        }
    }

    private static final class BurstState {
        String ip;
        int length;
    }
}
