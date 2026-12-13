package ua.kpi.comsys.streams;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import static org.junit.jupiter.api.Assertions.*;

@Timeout(2)
class SecurityLogAnalyzerTest {
    private static final LocalDateTime START = LocalDateTime.of(2026, 1, 1, 0, 0);
    private static final String A = "192.0.2.1";
    private static final String B = "192.0.2.2";
    private final SecurityLogAnalyzer analyzer = new SecurityLogAnalyzer();

    private static SecurityLog event(String ip, String level, int seconds) {
        return new SecurityLog(ip, level, "event " + seconds, START.plusSeconds(seconds));
    }

    private static Stream<SecurityLog> ips(String... addresses) {
        return Stream.of(addresses).map(ip -> event(ip, "INFO", 0));
    }

    @Test
    void findsFirstCriticalEventAndStopsReading() {
        var seen = new AtomicInteger();
        var stream = Stream.iterate(0, n -> n + 1)
                .map(n -> {
                    assertTrue(seen.incrementAndGet() <= 4, "Read past first match");
                    return event(A, n >= 3 ? "CRITICAL" : "INFO", n);
                });
        assertEquals(Optional.of(event(A, "CRITICAL", 3)), analyzer.findFirstCriticalEvent(stream));
        assertEquals(4, seen.get());
    }

    @Test
    void returnsEmptyForEmptyStreamOrNoExactMatch() {
        assertEquals(Optional.empty(), analyzer.findFirstCriticalEvent(Stream.empty()));
        assertEquals(Optional.empty(), analyzer.findFirstCriticalEvent(
                Stream.of(event(A, "critical", 0), event(B, "WARN", 1))));
    }

    @Test
    void readsInfiniteStreamThroughFirstDeadlineEvent() {
        var stream = Stream.iterate(0, n -> n + 1).map(n -> event(A, "INFO", n));
        assertEquals(List.of(event(A, "INFO", 0), event(A, "INFO", 1)),
                analyzer.getLogsBeforeDeadline(stream, START.plusSeconds(2)));
    }

    @Test
    void stopsAtFirstBoundaryEvenWhenOlderEventFollows() {
        var stream = Stream.of(event(A, "INFO", 1), event(B, "INFO", 0));
        assertTrue(analyzer.getLogsBeforeDeadline(stream, START.plusSeconds(1)).isEmpty());
        assertTrue(analyzer.getLogsBeforeDeadline(Stream.empty(), START).isEmpty());
        assertEquals(List.of(event(A, "INFO", 0)),
                analyzer.getLogsBeforeDeadline(ips(A), START.plusSeconds(1)));
    }

    @Test
    void reportsOncePerRunAndResetsOnChange() {
        assertEquals(List.of(A, B, A), analyzer.detectIpBursts(
                ips(A, A, A, B, A, B, B, B, A, A), 2, 10));
        assertTrue(analyzer.detectIpBursts(ips(A, B, A, B), 2, 10).isEmpty());
        assertTrue(analyzer.detectIpBursts(Stream.empty(), 2, 10).isEmpty());
    }

    @Test
    void thresholdOneReportsEachNewRun() {
        assertEquals(List.of(A, B, A), analyzer.detectIpBursts(ips(A, A, B, A), 1, 8));
    }

    @Test
    void stopsInfiniteSourceExactlyAtRequestedBurst() {
        var seen = new AtomicInteger();
        var stream = Stream.generate(() -> {
            int index = seen.getAndIncrement();
            assertTrue(index < 4, "Read past second burst");
            return event(index < 2 ? A : B, "INFO", index);
        });
        assertEquals(List.of(A, B), analyzer.detectIpBursts(stream, 2, 2));
        assertEquals(4, seen.get());
    }

    @Test
    void rejectsMissingArgumentsAndNonPositiveLimits() {
        assertAll(
                () -> assertThrows(IllegalArgumentException.class, () -> analyzer.findFirstCriticalEvent(null)),
                () -> assertThrows(IllegalArgumentException.class, () -> analyzer.getLogsBeforeDeadline(null, START)),
                () -> assertThrows(IllegalArgumentException.class, () -> analyzer.getLogsBeforeDeadline(ips(A), null)),
                () -> assertThrows(IllegalArgumentException.class, () -> analyzer.detectIpBursts(null, 1, 1)));
        for (int invalid : new int[] {-1, 0}) {
            assertThrows(IllegalArgumentException.class, () -> analyzer.detectIpBursts(ips(A), invalid, 1));
            assertThrows(IllegalArgumentException.class, () -> analyzer.detectIpBursts(ips(A), 1, invalid));
        }
    }
}
