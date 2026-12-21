// Command grpc-interop-java drives a Firestore gRPC endpoint with grpc-java (Netty) and the published Firestore
// stubs (com.google.api.grpc:grpc-google-cloud-firestore-v1), a second client implementation independent of the
// server's own gRPC and HTTP/2 code and of grpc-go (tools/grpc-interop-go). It runs the same scenarios as the
// grpc-go client, under the same names and with the same summaries, and prints one JSON object per line, so
// test/conformance/grpc_interop.py reads the output of either client.
//
// usage: grpc-interop-java HOST:PORT PROJECT
package fireemu.interop;

import com.google.firestore.v1.BatchGetDocumentsRequest;
import com.google.firestore.v1.BatchGetDocumentsResponse;
import com.google.firestore.v1.CommitRequest;
import com.google.firestore.v1.CommitResponse;
import com.google.firestore.v1.DeleteDocumentRequest;
import com.google.firestore.v1.Document;
import com.google.firestore.v1.FirestoreGrpc;
import com.google.firestore.v1.GetDocumentRequest;
import com.google.firestore.v1.ListDocumentsRequest;
import com.google.firestore.v1.ListDocumentsResponse;
import com.google.firestore.v1.ListenRequest;
import com.google.firestore.v1.ListenResponse;
import com.google.firestore.v1.RunQueryRequest;
import com.google.firestore.v1.RunQueryResponse;
import com.google.firestore.v1.StructuredQuery;
import com.google.firestore.v1.Target;
import com.google.firestore.v1.TargetChange;
import com.google.firestore.v1.Value;
import com.google.firestore.v1.Write;
import com.google.firestore.v1.WriteRequest;
import com.google.firestore.v1.WriteResponse;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonParser;
import com.google.protobuf.Empty;
import com.google.protobuf.util.JsonFormat;
import io.grpc.CallOptions;
import io.grpc.ClientInterceptors;
import io.grpc.Channel;
import io.grpc.ManagedChannel;
import io.grpc.Metadata;
import io.grpc.MethodDescriptor;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import io.grpc.protobuf.ProtoUtils;
import io.grpc.stub.ClientCalls;
import io.grpc.stub.MetadataUtils;
import io.grpc.stub.StreamObserver;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

public final class Main {
    private static final int BIG_LEN = 900_000; // larger than a frame (16 KiB) and the default flow-control window (64 KiB)
    private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();

    private static String db;
    private static String docs;

    /** One line of output; null fields are left out, as the grpc-go client's omitempty does. */
    private static final class Result {
        String code;
        String message = "";
        Object summary;

        Result(String code, String message, Object summary) {
            this.code = code;
            this.message = message == null ? "" : message;
            this.summary = summary;
        }
    }

    private interface Body {
        Result run(Channel ch, FirestoreGrpc.FirestoreBlockingStub blocking, FirestoreGrpc.FirestoreStub async)
                throws Exception;
    }

    private record Scenario(String name, Status.Code want, Body body) {}

    // The names grpc-go gives codes.Code (codes.Code.String), so both clients print the same text.
    private static String codeName(Status.Code c) {
        String s = c.name();
        StringBuilder out = new StringBuilder();
        for (String part : s.split("_")) {
            out.append(part.charAt(0)).append(part.substring(1).toLowerCase());
        }
        String n = out.toString();
        return switch (c) {
            case OK -> "OK";
            case CANCELLED -> "Canceled";
            default -> n;
        };
    }

    private static Result fromError(Throwable t, String stage, Object summary) {
        Status s = Status.fromThrowable(t);
        String msg = s.getDescription() == null ? "" : s.getDescription();
        return new Result(codeName(s.getCode()), stage + msg, summary);
    }

    private static Value str(String s) {
        return Value.newBuilder().setStringValue(s).build();
    }

    private static Value integer(long n) {
        return Value.newBuilder().setIntegerValue(n).build();
    }

    private static Write update(String name, Map<String, Value> fields) {
        return Write.newBuilder()
                .setUpdate(Document.newBuilder().setName(docs + "/" + name).putAllFields(fields))
                .build();
    }

    private static String shortName(String name) {
        String prefix = docs + "/";
        return name.startsWith(prefix) ? name.substring(prefix.length()) : name;
    }

    /** The fields as protobuf JSON, as the grpc-go client renders them (protojson of a Document). */
    private static JsonElement canonical(Map<String, Value> fields) throws Exception {
        Document doc = Document.newBuilder().putAllFields(fields).build();
        return JsonParser.parseString(JsonFormat.printer().omittingInsignificantWhitespace().print(doc));
    }

    private static Map<String, Object> map(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    private static <T> Result unary(Function<Void, T> call, Function<T, Object> summary) {
        try {
            T r = call.apply(null);
            return new Result("OK", "", summary == null ? null : summary.apply(r));
        } catch (StatusRuntimeException e) {
            return fromError(e, "", null);
        }
    }

    /** A bidirectional call read one message at a time. */
    private static final class Bidi<Req, Resp> implements StreamObserver<Resp> {
        final LinkedBlockingQueue<Object> inbox = new LinkedBlockingQueue<>();
        StreamObserver<Req> out;
        private static final Object EOF = new Object();

        @Override
        public void onNext(Resp value) {
            inbox.add(value);
        }

        @Override
        public void onError(Throwable t) {
            inbox.add(t);
        }

        @Override
        public void onCompleted() {
            inbox.add(EOF);
        }

        /** The next message; null at the end of the stream; throws the call's error. */
        @SuppressWarnings("unchecked")
        Resp recv() throws Throwable {
            Object o = inbox.poll(20, TimeUnit.SECONDS);
            if (o == null) {
                throw Status.DEADLINE_EXCEEDED.withDescription("no message in 20 s").asRuntimeException();
            }
            if (o == EOF) {
                return null;
            }
            if (o instanceof Throwable t) {
                throw t;
            }
            return (Resp) o;
        }
    }

    private static final List<Scenario> SCENARIOS = List.of(
            new Scenario("commit-create", Status.Code.OK, (ch, c, a) -> unary(
                    v -> c.commit(CommitRequest.newBuilder().setDatabase(db)
                            .addWrites(update("interop/a", Map.of("n", integer(1), "s", str("one"))))
                            .addWrites(update("interop/b", Map.of("n", integer(2), "s", str("two"))))
                            .build()),
                    (CommitResponse r) -> map("writeResults", r.getWriteResultsCount(), "hasCommitTime", r.hasCommitTime()))),
            new Scenario("get-document", Status.Code.OK, (ch, c, a) -> {
                try {
                    Document d = c.getDocument(GetDocumentRequest.newBuilder().setName(docs + "/interop/a").build());
                    return new Result("OK", "", map("name", shortName(d.getName()), "fields", canonical(d.getFieldsMap())));
                } catch (StatusRuntimeException e) {
                    return fromError(e, "", null);
                }
            }),
            new Scenario("get-document-with-deadline-header", Status.Code.OK, (ch, c, a) -> unary(
                    v -> c.withDeadlineAfter(10, TimeUnit.SECONDS) // sent as grpc-timeout
                            .getDocument(GetDocumentRequest.newBuilder().setName(docs + "/interop/b").build()),
                    (Document d) -> shortName(d.getName()))),
            new Scenario("get-missing-document", Status.Code.NOT_FOUND, (ch, c, a) -> unary(
                    v -> c.getDocument(GetDocumentRequest.newBuilder().setName(docs + "/interop/missing").build()), null)),
            new Scenario("get-malformed-name", Status.Code.INVALID_ARGUMENT, (ch, c, a) -> unary(
                    v -> c.getDocument(GetDocumentRequest.newBuilder().setName("not-a-document-name").build()), null)),
            new Scenario("batch-get-server-streaming", Status.Code.OK, (ch, c, a) -> {
                List<String> got = new ArrayList<>();
                try {
                    Iterator<BatchGetDocumentsResponse> it = c.batchGetDocuments(BatchGetDocumentsRequest.newBuilder()
                            .setDatabase(db).addDocuments(docs + "/interop/a").addDocuments(docs + "/interop/missing")
                            .addDocuments(docs + "/interop/b").build());
                    while (it.hasNext()) {
                        BatchGetDocumentsResponse r = it.next();
                        got.add(r.hasFound() ? "found:" + shortName(r.getFound().getName()) : "missing:" + shortName(r.getMissing()));
                    }
                } catch (StatusRuntimeException e) {
                    Collections.sort(got);
                    return fromError(e, "", got);
                }
                Collections.sort(got);
                return new Result("OK", "", got);
            }),
            new Scenario("run-query-server-streaming", Status.Code.OK, (ch, c, a) -> {
                List<String> got = new ArrayList<>();
                try {
                    Iterator<RunQueryResponse> it = c.runQuery(RunQueryRequest.newBuilder().setParent(docs)
                            .setStructuredQuery(StructuredQuery.newBuilder()
                                    .addFrom(StructuredQuery.CollectionSelector.newBuilder().setCollectionId("interop"))
                                    .addOrderBy(StructuredQuery.Order.newBuilder()
                                            .setField(StructuredQuery.FieldReference.newBuilder().setFieldPath("n"))
                                            .setDirection(StructuredQuery.Direction.DESCENDING)))
                            .build());
                    while (it.hasNext()) {
                        RunQueryResponse r = it.next();
                        if (r.hasDocument()) {
                            got.add(shortName(r.getDocument().getName()));
                        }
                    }
                } catch (StatusRuntimeException e) {
                    return fromError(e, "", got.isEmpty() ? null : got);
                }
                return new Result("OK", "", got.isEmpty() ? null : got);
            }),
            new Scenario("list-documents", Status.Code.OK, (ch, c, a) -> unary(
                    v -> c.listDocuments(ListDocumentsRequest.newBuilder().setParent(docs).setCollectionId("interop").build()),
                    (ListDocumentsResponse r) -> {
                        List<String> got = new ArrayList<>();
                        r.getDocumentsList().forEach(d -> got.add(shortName(d.getName())));
                        return got.isEmpty() ? null : got;
                    })),
            new Scenario("large-message-both-ways", Status.Code.OK, (ch, c, a) -> {
                String big = "x".repeat(BIG_LEN - 1) + "!";
                try {
                    c.commit(CommitRequest.newBuilder().setDatabase(db)
                            .addWrites(update("interop/big", Map.of("s", str(big)))).build());
                } catch (StatusRuntimeException e) {
                    return fromError(e, "commit: ", null);
                }
                try {
                    Document d = c.getDocument(GetDocumentRequest.newBuilder().setName(docs + "/interop/big").build());
                    String s = d.getFieldsOrDefault("s", Value.getDefaultInstance()).getStringValue();
                    return new Result("OK", "", map("len", s.getBytes(java.nio.charset.StandardCharsets.UTF_8).length,
                            "intact", s.equals(big)));
                } catch (StatusRuntimeException e) {
                    return fromError(e, "", null);
                }
            }),
            new Scenario("concurrent-calls-over-stream-limit", Status.Code.OK, (ch, c, a) -> {
                final int n = 40;
                List<CompletableFuture<String>> calls = new ArrayList<>();
                for (int i = 0; i < n; i++) {
                    CompletableFuture<String> f = new CompletableFuture<>();
                    a.getDocument(GetDocumentRequest.newBuilder().setName(docs + "/interop/a").build(),
                            new StreamObserver<>() {
                                @Override
                                public void onNext(Document value) {}

                                @Override
                                public void onError(Throwable t) {
                                    f.complete(codeName(Status.fromThrowable(t).getCode()));
                                }

                                @Override
                                public void onCompleted() {
                                    f.complete("OK");
                                }
                            });
                    calls.add(f);
                }
                Map<String, Integer> counts = new TreeMap<>();
                for (CompletableFuture<String> f : calls) {
                    counts.merge(f.get(20, TimeUnit.SECONDS), 1, Integer::sum);
                }
                String code = counts.getOrDefault("OK", 0) == n ? "OK" : "MIXED";
                return new Result(code, "", counts);
            }),
            new Scenario("write-stream-bidi", Status.Code.OK, (ch, c, a) -> {
                List<String> steps = new ArrayList<>();
                Bidi<WriteRequest, WriteResponse> s = new Bidi<>();
                String stage = "open";
                try {
                    s.out = a.write(s);
                    stage = "handshake send";
                    s.out.onNext(WriteRequest.newBuilder().setDatabase(db).build());
                    stage = "handshake recv";
                    WriteResponse hs = s.recv();
                    if (hs == null) {
                        throw Status.UNKNOWN.withDescription("EOF").asRuntimeException();
                    }
                    steps.add("handshake token=" + !hs.getStreamToken().isEmpty() + " results=" + hs.getWriteResultsCount());
                    stage = "write send";
                    s.out.onNext(WriteRequest.newBuilder().setStreamToken(hs.getStreamToken())
                            .addWrites(update("interop/w", Map.of("n", integer(3)))).build());
                    stage = "write recv";
                    WriteResponse wr = s.recv();
                    if (wr == null) {
                        throw Status.UNKNOWN.withDescription("EOF").asRuntimeException();
                    }
                    steps.add("write token=" + !wr.getStreamToken().isEmpty() + " results=" + wr.getWriteResultsCount());
                    stage = "close";
                    s.out.onCompleted();
                    if (s.recv() == null) {
                        steps.add("eof");
                    }
                    return new Result("OK", "", steps);
                } catch (Throwable t) {
                    return fromError(t, stage + ": ", steps);
                }
            }),
            new Scenario("listen-bidi", Status.Code.OK, (ch, c, a) -> {
                List<String> events = new ArrayList<>();
                Bidi<ListenRequest, ListenResponse> s = new Bidi<>();
                try {
                    s.out = a.listen(s);
                    s.out.onNext(ListenRequest.newBuilder().setDatabase(db).setAddTarget(Target.newBuilder()
                            .setTargetId(7)
                            .setQuery(Target.QueryTarget.newBuilder().setParent(docs)
                                    .setStructuredQuery(StructuredQuery.newBuilder()
                                            .addFrom(StructuredQuery.CollectionSelector.newBuilder().setCollectionId("interop"))
                                            .setWhere(StructuredQuery.Filter.newBuilder().setFieldFilter(
                                                    StructuredQuery.FieldFilter.newBuilder()
                                                            .setField(StructuredQuery.FieldReference.newBuilder().setFieldPath("n"))
                                                            .setOp(StructuredQuery.FieldFilter.Operator.LESS_THAN_OR_EQUAL)
                                                            .setValue(integer(2)))))))
                            .build());
                    while (true) {
                        ListenResponse r = s.recv();
                        if (r == null) {
                            break;
                        }
                        if (r.hasTargetChange()) {
                            TargetChange tc = r.getTargetChange();
                            // Go prints a []int32 as [7 8] and an empty one as [].
                            StringBuilder ids = new StringBuilder("[");
                            for (int i = 0; i < tc.getTargetIdsCount(); i++) {
                                ids.append(i == 0 ? "" : " ").append(tc.getTargetIds(i));
                            }
                            events.add("target " + tc.getTargetChangeType().name() + " " + ids + "]");
                            if (tc.getTargetChangeType() == TargetChange.TargetChangeType.CURRENT) {
                                s.out.onError(Status.CANCELLED.withDescription("done").asRuntimeException());
                                break;
                            }
                        } else if (r.hasDocumentChange()) {
                            events.add("document " + shortName(r.getDocumentChange().getDocument().getName()));
                        } else {
                            events.add("other");
                        }
                    }
                    return new Result("OK", "", events);
                } catch (Throwable t) {
                    return fromError(t, "", events);
                }
            }),
            new Scenario("compressed-request", Status.Code.UNIMPLEMENTED, (ch, c, a) -> unary(
                    v -> c.withCompression("gzip")
                            .getDocument(GetDocumentRequest.newBuilder().setName(docs + "/interop/a").build()), null)),
            new Scenario("unknown-method", Status.Code.UNIMPLEMENTED, (ch, c, a) -> {
                MethodDescriptor<Empty, Empty> m = MethodDescriptor.<Empty, Empty>newBuilder()
                        .setType(MethodDescriptor.MethodType.UNARY)
                        .setFullMethodName("google.firestore.v1.Firestore/NoSuchMethod")
                        .setRequestMarshaller(ProtoUtils.marshaller(Empty.getDefaultInstance()))
                        .setResponseMarshaller(ProtoUtils.marshaller(Empty.getDefaultInstance()))
                        .build();
                return unary(v -> ClientCalls.blockingUnaryCall(ch, m,
                        CallOptions.DEFAULT.withDeadlineAfter(20, TimeUnit.SECONDS), Empty.getDefaultInstance()), null);
            }),
            new Scenario("delete-and-confirm", Status.Code.NOT_FOUND, (ch, c, a) -> {
                try {
                    c.deleteDocument(DeleteDocumentRequest.newBuilder().setName(docs + "/interop/big").build());
                } catch (StatusRuntimeException e) {
                    return fromError(e, "delete: ", null);
                }
                return unary(v -> c.getDocument(GetDocumentRequest.newBuilder().setName(docs + "/interop/big").build()), null);
            }));

    public static void main(String[] args) throws Exception {
        if (args.length != 2) {
            System.err.println("usage: grpc-interop-java HOST:PORT PROJECT");
            System.exit(2);
        }
        db = "projects/" + args[1] + "/databases/(default)";
        docs = db + "/documents";
        int colon = args[0].lastIndexOf(':');
        ManagedChannel conn = NettyChannelBuilder.forAddress(args[0].substring(0, colon),
                        Integer.parseInt(args[0].substring(colon + 1)))
                .usePlaintext()
                .maxInboundMessageSize(16 << 20)
                .build();
        Metadata md = new Metadata();
        md.put(Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER), "Bearer owner");
        md.put(Metadata.Key.of("x-goog-request-params", Metadata.ASCII_STRING_MARSHALLER),
                "project_id=" + args[1] + "&database_id=(default)");
        Channel ch = ClientInterceptors.intercept(conn, MetadataUtils.newAttachHeadersInterceptor(md));
        try {
            for (Scenario sc : SCENARIOS) {
                FirestoreGrpc.FirestoreBlockingStub blocking = FirestoreGrpc.newBlockingStub(ch)
                        .withDeadlineAfter(20, TimeUnit.SECONDS);
                FirestoreGrpc.FirestoreStub async = FirestoreGrpc.newStub(ch).withDeadlineAfter(20, TimeUnit.SECONDS);
                Result r = sc.body().run(ch, blocking, async);
                Map<String, Object> line = new LinkedHashMap<>();
                line.put("name", sc.name());
                line.put("code", r.code);
                line.put("want", codeName(sc.want()));
                if (r.summary != null) {
                    line.put("summary", r.summary);
                }
                if (!r.message.isEmpty()) {
                    line.put("message", r.message);
                }
                System.out.println(GSON.toJson(line));
                System.out.flush();
            }
        } finally {
            conn.shutdownNow().awaitTermination(10, TimeUnit.SECONDS);
        }
    }
}
