package dev.lanshi.aiops.application.feishu;

import dev.lanshi.aiops.application.incident.IncidentService;
import dev.lanshi.aiops.contracts.ApproveRequest;
import dev.lanshi.aiops.contracts.IncidentCreate;
import dev.lanshi.aiops.contracts.RejectRequest;
import dev.lanshi.aiops.contracts.TriageGuidanceRequest;
import dev.lanshi.aiops.contracts.ValidationException;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.integrations.approvals.DashboardLinks;
import dev.lanshi.aiops.infrastructure.integrations.approvals.FeishuClient;
import dev.lanshi.aiops.infrastructure.integrations.approvals.FeishuEvent;
import dev.lanshi.aiops.infrastructure.integrations.approvals.FeishuException;
import dev.lanshi.aiops.infrastructure.integrations.approvals.FeishuReplyClient;
import dev.lanshi.aiops.infrastructure.integrations.approvals.NotificationTemplates;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.persistence.FeishuMessageReceiptRecord;
import dev.lanshi.aiops.infrastructure.persistence.IncidentRepository;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import tools.jackson.databind.json.JsonMapper;

/**
 * Inbound Feishu bot message and approval-card event handling.
 */
@Service
public final class FeishuService {

    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );
    private static final Pattern MENTION_KEY = Pattern.compile(
        "@_user_\\d+"
    );
    private static final Pattern WHITESPACE = Pattern.compile(
        "(?U)\\s+"
    );
    private static final Pattern INCIDENT_REF = Pattern.compile("^INC-\\S*");
    private static final Pattern SHA256_HASH = Pattern.compile(
        "^sha256:[0-9a-fA-F]{64}$"
    );
    private static final Set<String> ALLOWED_SEVERITIES = Set.of(
        "critical",
        "high",
        "medium",
        "low",
        "info",
        "warning"
    );
    private static final int MAX_MESSAGE_CHARS = 2000;

    private final Settings settings;
    private final IncidentService incidentService;
    private final IncidentRepository repository;
    private final FeishuReplyClient fixedReplyClient;

    @Autowired
    public FeishuService(
        Settings settings,
        IncidentService incidentService,
        IncidentRepository repository
    ) {
        this(settings, incidentService, repository, null);
    }

    public FeishuService(
        Settings settings,
        IncidentService incidentService,
        IncidentRepository repository,
        FeishuReplyClient fixedReplyClient
    ) {
        this.settings = settings;
        this.incidentService = incidentService;
        this.repository = repository;
        this.fixedReplyClient = fixedReplyClient;
    }

    // ------------------------------------------------------------------ card actions

    private record CardAction(
        String incidentId,
        String approvalId,
        String approvedAction,
        String approvedParamsHash,
        String decision,
        String operatorOpenId,
        String chatId,
        String messageId
    ) {}

    private record CardParse(CardAction action, String reason) {}

    public Map<String, Object> handleCardAction(FeishuEvent envelope) {
        var parsed = parseCardAction(envelope);
        if (parsed.action() == null) {
            return ignored(parsed.reason());
        }
        var action = parsed.action();
        var actor = NotificationTemplates.truncate(
            "feishu:" + action.operatorOpenId(),
            128
        );
        var concreteHash = SHA256_HASH.matcher(
            action.approvedParamsHash() == null
                ? ""
                : action.approvedParamsHash()
        ).matches()
            ? action.approvedParamsHash()
            : null;
        Map<String, Object> serviceResult;
        try {
            if ("approve".equals(action.decision())) {
                var request = new ApproveRequest(
                    action.approvalId(),
                    action.approvedAction(),
                    concreteHash,
                    null,
                    actor,
                    null,
                    null,
                    "approved via Feishu interactive card"
                );
                serviceResult = incidentService.approveIncident(
                    action.incidentId(),
                    request
                );
            } else {
                var request = new RejectRequest(
                    action.approvalId(),
                    actor,
                    null,
                    "rejected via Feishu interactive card",
                    action.approvedAction(),
                    concreteHash
                );
                serviceResult = incidentService.rejectIncident(
                    action.incidentId(),
                    request
                );
            }
        } catch (ApiError exception) {
            return cardFailure(
                action,
                actor,
                exception.code().name(),
                exception.getMessage()
            );
        } catch (ValidationException exception) {
            var message = exception.errors().isEmpty()
                ? exception.getMessage()
                : exception.errors().getFirst().reason();
            return cardFailure(
                action,
                actor,
                ErrorCode.VALIDATION_ERROR.name(),
                message
            );
        } catch (IllegalArgumentException exception) {
            return cardFailure(
                action,
                actor,
                ErrorCode.VALIDATION_ERROR.name(),
                exception.getMessage()
            );
        }
        var response = new LinkedHashMap<String, Object>();
        response.put("ok", true);
        response.put("accepted", true);
        response.put("incident_id", action.incidentId());
        response.put("approval_id", action.approvalId());
        response.put("decision", action.decision());
        response.put("actor", actor);
        response.put("status", serviceResult.get("status"));
        response.put(
            "idempotent",
            Boolean.TRUE.equals(serviceResult.get("idempotent"))
        );
        var toast = new LinkedHashMap<String, Object>();
        toast.put("type", "success");
        toast.put(
            "content",
            "approve".equals(action.decision())
                ? "已批准，执行任务已入队"
                : "已拒绝并升级人工处理"
        );
        response.put("toast", toast);
        return response;
    }

    private static Map<String, Object> cardFailure(
        CardAction action,
        String actor,
        String code,
        String message
    ) {
        var error = new LinkedHashMap<String, Object>();
        error.put("code", code);
        error.put("message", Redactor.redactText(message, 200));
        var toast = new LinkedHashMap<String, Object>();
        toast.put("type", "error");
        toast.put("content", "审批未完成: " + code);
        var response = new LinkedHashMap<String, Object>();
        response.put("ok", true);
        response.put("accepted", false);
        response.put("error", error);
        response.put("toast", toast);
        response.put("actor", actor);
        response.put("decision", action.decision());
        return response;
    }

    private CardParse parseCardAction(FeishuEvent envelope) {
        var event = envelope.event();
        String operatorOpenId;
        Map<String, Object> context;
        Object actionValue;
        String messageId;
        if ("card_action".equals(envelope.kind())) {
            operatorOpenId = firstNonEmpty(
                stringValue(event.get("open_id")),
                stringValue(
                    asMap(event.get("operator")).get("open_id")
                )
            );
            context = asMap(event.get("context"));
            actionValue = event.get("action");
            messageId = firstNonEmpty(
                stringValue(context.get("open_message_id")),
                stringValue(event.get("open_message_id")),
                stringValue(event.get("message_id")),
                envelope.eventId()
            );
        } else if (
            "event".equals(envelope.kind())
                && envelope.eventType() != null
                && envelope.eventType().startsWith("card.action.trigger")
        ) {
            var operator = asMap(event.get("operator"));
            operatorOpenId = firstNonEmpty(
                stringValue(operator.get("open_id")),
                stringValue(event.get("open_id"))
            );
            context = asMap(event.get("context"));
            actionValue = event.get("action");
            messageId = firstNonEmpty(
                stringValue(context.get("open_message_id")),
                stringValue(event.get("message_id"))
            );
        } else {
            return new CardParse(null, "not_a_card_action");
        }
        var chatIds = new LinkedHashSet<String>();
        for (var candidate : new Object[] {
            context.get("chat_id"),
            context.get("open_chat_id"),
            event.get("open_chat_id"),
            event.get("chat_id")
        }) {
            var text = stringValue(candidate).strip();
            if (!text.isEmpty()) {
                chatIds.add(text);
            }
        }
        if (chatIds.size() > 1) {
            return new CardParse(null, "conflicting_chat_id");
        }
        var chatId = chatIds.isEmpty() ? "" : chatIds.iterator().next();
        if (!(actionValue instanceof Map<?, ?> rawAction)) {
            return new CardParse(null, "missing_card_action_value");
        }
        var action = asMap(rawAction);
        if (!(action.get("value") instanceof Map<?, ?> rawValue)) {
            return new CardParse(null, "missing_card_action_value");
        }
        var value = asMap(rawValue);
        var kind = stringValue(value.get("kind"));
        var decision = stringValue(value.get("decision"))
            .toLowerCase(Locale.ROOT);
        if (!"approval_card".equals(kind)) {
            return new CardParse(null, "unsupported_card_action");
        }
        if (!"approve".equals(decision) && !"reject".equals(decision)) {
            return new CardParse(null, "unsupported_decision");
        }
        var approvalId = stringValue(value.get("approval_id")).strip();
        var incidentId = stringValue(value.get("incident_id")).strip();
        var approvedAction = stringValue(
            value.get("approved_action")
        ).strip();
        var approvedParamsHash = stringValue(
            value.get("approved_params_hash")
        ).strip();
        if (
            approvalId.isEmpty()
                || incidentId.isEmpty()
                || approvedAction.isEmpty()
        ) {
            return new CardParse(null, "missing_binding_fields");
        }
        var chatAllow = Set.copyOf(settings.feishuAllowedChatIds());
        var userAllow = Set.copyOf(settings.feishuAllowedOpenIds());
        if (chatAllow.isEmpty() && userAllow.isEmpty()) {
            return new CardParse(null, "allowlist_not_configured");
        }
        if (!chatAllow.isEmpty() && !chatAllow.contains(chatId)) {
            return new CardParse(null, "chat_not_allowed");
        }
        var approvalChat = settings.feishuApprovalChatId() == null
            ? ""
            : settings.feishuApprovalChatId().strip();
        if (!approvalChat.isEmpty() && !approvalChat.equals(chatId)) {
            return new CardParse(null, "chat_not_allowed");
        }
        if (
            !userAllow.isEmpty()
                && !userAllow.contains(operatorOpenId)
        ) {
            return new CardParse(null, "sender_not_allowed");
        }
        if (operatorOpenId.isEmpty()) {
            return new CardParse(null, "missing_operator");
        }
        return new CardParse(
            new CardAction(
                NotificationTemplates.truncate(incidentId, 64),
                NotificationTemplates.truncate(approvalId, 80),
                NotificationTemplates.truncate(approvedAction, 128),
                NotificationTemplates.truncate(approvedParamsHash, 100),
                decision,
                NotificationTemplates.truncate(operatorOpenId, 100),
                NotificationTemplates.truncate(chatId, 128),
                messageId == null || messageId.isEmpty()
                    ? null
                    : NotificationTemplates.truncate(messageId, 128)
            ),
            ""
        );
    }

    // ------------------------------------------------------------------ messages

    private record FeishuMessage(
        String messageId,
        String chatId,
        String senderOpenId,
        String senderName,
        String text,
        String messageCreateTime,
        String rootId,
        String parentId
    ) {}

    private record MessageParse(FeishuMessage message, String reason) {}

    public Map<String, Object> handleMessage(FeishuEvent envelope) {
        FeishuReplyClient replyClient = fixedReplyClient;
        FeishuClient temporary = null;
        if (
            replyClient == null
                && isTruthy(settings.feishuAppId())
                && isTruthy(settings.feishuAppSecret())
        ) {
            temporary = new FeishuClient(
                settings.feishuAppId(),
                settings.feishuAppSecret(),
                settings.feishuApiBaseUrl(),
                FeishuClient.FEISHU_REPLY_TIMEOUT_SECONDS,
                new dev.lanshi.aiops.infrastructure.integrations.approvals.JdkApprovalHttpTransport()
            );
            replyClient = temporary;
        }
        try {
            return handleMessageWithClient(
                envelope,
                replyClient
            );
        } finally {
            if (temporary != null) {
                temporary.close();
            }
        }
    }

    private Map<String, Object> handleMessageWithClient(
        FeishuEvent envelope,
        FeishuReplyClient replyClient
    ) {
        var parsed = normalizeMessage(envelope);
        if (parsed.message() == null) {
            return ignored(parsed.reason());
        }
        var message = parsed.message();
        var existing = repository.findFeishuMessageReceipt(
            message.messageId()
        );
        if (existing.isPresent()) {
            var response = new LinkedHashMap<String, Object>();
            response.put("ok", true);
            response.put("duplicate", true);
            response.put(
                "incident_id",
                existing.get().incidentId()
            );
            response.put("replied", false);
            return response;
        }
        var thread = threadIncident(message);
        if (!thread.error().isEmpty()) {
            return ignored(thread.error());
        }
        var matcher = INCIDENT_REF.matcher(message.text());
        String refIncident = null;
        String guidanceText = message.text();
        if (matcher.lookingAt()) {
            refIncident = matcher.group();
            guidanceText = message.text()
                .substring(matcher.end())
                .strip();
        }
        if (
            refIncident != null
                && thread.incidentId() != null
                && !refIncident.equals(thread.incidentId())
        ) {
            return ignored("conflicting_incident_association");
        }
        var guidanceIncident = refIncident != null
            ? refIncident
            : thread.incidentId();
        if (guidanceIncident != null) {
            if (guidanceText.isEmpty()) {
                return ignored("empty_guidance");
            }
            var rejection = guidanceRejection(
                guidanceIncident,
                message
            );
            if (!rejection.isEmpty()) {
                return ignored(rejection);
            }
            return handleGuidance(
                envelope,
                message,
                replyClient,
                guidanceIncident,
                guidanceText
            );
        }
        return createIncidentFromMessage(
            envelope,
            message,
            replyClient
        );
    }

    private record ThreadResult(String incidentId, String error) {}

    private ThreadResult threadIncident(FeishuMessage message) {
        var refs = new ArrayList<String>();
        for (var ref : new String[] {
            message.rootId(),
            message.parentId()
        }) {
            if (
                ref != null
                    && !ref.isEmpty()
                    && !refs.contains(ref)
            ) {
                refs.add(ref);
            }
        }
        if (refs.isEmpty()) {
            return new ThreadResult(null, "");
        }
        var incidents = new LinkedHashSet<String>();
        for (var ref : refs) {
            var receipt = repository.findFeishuMessageReceipt(ref);
            if (receipt.isEmpty()) {
                continue;
            }
            if (
                !message.chatId().equals(
                    receipt.get().chatId() == null
                        ? ""
                        : receipt.get().chatId()
                )
            ) {
                return new ThreadResult(null, "thread_chat_mismatch");
            }
            var bound = receipt.get().incidentId();
            if (bound == null || bound.isEmpty()) {
                return new ThreadResult(null, "thread_not_bound");
            }
            incidents.add(bound);
        }
        if (incidents.isEmpty()) {
            return new ThreadResult(null, "unknown_thread_reply");
        }
        if (incidents.size() > 1) {
            return new ThreadResult(
                null,
                "conflicting_incident_association"
            );
        }
        return new ThreadResult(incidents.iterator().next(), "");
    }

    private String guidanceRejection(
        String incidentId,
        FeishuMessage message
    ) {
        Map<String, Object> incident;
        try {
            incident = incidentService.getIncident(incidentId);
        } catch (ApiError exception) {
            if (exception.code() == ErrorCode.INCIDENT_NOT_FOUND) {
                return "invalid_incident_reference";
            }
            return "incident_lookup_failed";
        }
        var status = stringValue(incident.get("status"));
        if ("CLOSED".equals(status)) {
            return "incident_closed";
        }
        if ("SUPPRESSED".equals(status)) {
            return "incident_not_active";
        }
        var alert = asMap(incident.get("alert"));
        var originChat = stringValue(alert.get("feishu_chat_id")).strip();
        if ("feishu".equals(stringValue(incident.get("source")))) {
            if (
                originChat.isEmpty()
                    || !originChat.equals(message.chatId())
            ) {
                return "feishu_origin_chat_mismatch";
            }
            return "";
        }
        if (
            !originChat.isEmpty()
                && !originChat.equals(message.chatId())
        ) {
            return "feishu_origin_chat_mismatch";
        }
        var approvalChat = settings.feishuApprovalChatId() == null
            ? ""
            : settings.feishuApprovalChatId().strip();
        if (
            approvalChat.isEmpty()
                || !approvalChat.equals(message.chatId())
        ) {
            return "chat_not_allowed";
        }
        var chatAllow = settings.feishuAllowedChatIds();
        if (
            !chatAllow.isEmpty()
                && !chatAllow.contains(message.chatId())
        ) {
            return "chat_not_allowed";
        }
        var userAllow = settings.feishuAllowedOpenIds();
        if (userAllow.isEmpty()) {
            return "allowlist_not_configured";
        }
        if (!userAllow.contains(message.senderOpenId())) {
            return "sender_not_allowed";
        }
        return "";
    }

    private Map<String, Object> handleGuidance(
        FeishuEvent envelope,
        FeishuMessage message,
        FeishuReplyClient replyClient,
        String incidentId,
        String guidanceText
    ) {
        var requestId = guidanceRequestId(message.messageId());
        var operator = NotificationTemplates.truncate(
            "feishu:" + message.senderOpenId(),
            128
        );
        Map<String, Object> guidanceResponse;
        try {
            guidanceResponse = incidentService.provideTriageGuidance(
                incidentId,
                new TriageGuidanceRequest(
                    requestId,
                    operator,
                    guidanceText
                )
            );
        } catch (ValidationException exception) {
            return ignored("invalid_guidance");
        } catch (ApiError exception) {
            return ignored(guidanceErrorReason(exception.code()));
        }
        var now = Timestamps.utcNow();
        try {
            repository.insertFeishuMessageReceipt(
                new FeishuMessageReceiptRecord(
                    message.messageId(),
                    envelope.eventId(),
                    message.chatId(),
                    message.senderOpenId(),
                    incidentId,
                    now
                )
            );
        } catch (DataIntegrityViolationException exception) {
            var existing = repository.findFeishuMessageReceipt(
                message.messageId()
            );
            var response = new LinkedHashMap<String, Object>();
            response.put("ok", true);
            response.put("duplicate", true);
            response.put(
                "incident_id",
                existing.isPresent()
                        && existing.get().incidentId() != null
                        && !existing.get().incidentId().isEmpty()
                    ? existing.get().incidentId()
                    : incidentId
            );
            response.put("replied", false);
            return response;
        }
        var result = new LinkedHashMap<String, Object>();
        result.put("ok", true);
        result.put(
            "duplicate",
            isTruthy(guidanceResponse.get("idempotent"))
        );
        result.put("incident_id", incidentId);
        result.put("guidance", true);
        result.put("replied", false);
        attachReply(
            result,
            replyClient,
            message.messageId(),
            buildGuidanceReplyText(
                incidentId,
                settings.dashboardUrl()
            )
        );
        return result;
    }

    private Map<String, Object> createIncidentFromMessage(
        FeishuEvent envelope,
        FeishuMessage message,
        FeishuReplyClient replyClient
    ) {
        var severity = settings.feishuDefaultSeverity() == null
            ? "medium"
            : settings.feishuDefaultSeverity().strip().toLowerCase(
                Locale.ROOT
            );
        if (!ALLOWED_SEVERITIES.contains(severity)) {
            severity = "medium";
        }
        var now = Timestamps.utcNow();
        var alert = new LinkedHashMap<String, Object>();
        alert.put("alert_name", "FeishuOperatorRequest");
        alert.put("kind", "feishu_operator_request");
        alert.put("description", message.text());
        alert.put("text", message.text());
        alert.put("feishu_chat_id", message.chatId());
        alert.put("feishu_message_id", message.messageId());
        alert.put("feishu_sender_open_id", message.senderOpenId());
        alert.put("feishu_sender_name", message.senderName());
        alert.put("requested_at", Timestamps.isoformatZ(now));
        if (
            message.messageCreateTime() != null
                && !message.messageCreateTime().isEmpty()
        ) {
            alert.put(
                "feishu_message_create_time",
                message.messageCreateTime()
            );
        }
        IncidentCreate payload;
        try {
            payload = new IncidentCreate(
                "feishu",
                stripOrDefault(
                    settings.feishuDefaultService(),
                    "feishu-ops"
                ),
                stripOrDefault(
                    settings.feishuDefaultTarget(),
                    "lanshi-dev"
                ),
                severity,
                NotificationTemplates.truncate(
                    "feishu:" + message.messageId(),
                    256
                ),
                null,
                alert,
                now
            );
        } catch (RuntimeException exception) {
            throw new FeishuException(
                "Feishu incident configuration is invalid"
            );
        }
        var requestId = envelope.eventId() != null
                && !envelope.eventId().isEmpty()
            ? NotificationTemplates.truncate(envelope.eventId(), 128)
            : "feishu-" + message.messageId();
        var created = incidentService.createIncident(
            payload,
            requestId,
            null
        );
        var response = created.body();
        var incidentId = stringValue(response.get("incident_id"));
        try {
            repository.insertFeishuMessageReceipt(
                new FeishuMessageReceiptRecord(
                    message.messageId(),
                    envelope.eventId(),
                    message.chatId(),
                    message.senderOpenId(),
                    incidentId,
                    now
                )
            );
        } catch (DataIntegrityViolationException exception) {
            var existing = repository.findFeishuMessageReceipt(
                message.messageId()
            );
            if (
                existing.isPresent()
                    && existing.get().incidentId() != null
                    && !existing.get().incidentId().isEmpty()
            ) {
                incidentId = existing.get().incidentId();
            }
            var duplicateResponse = new LinkedHashMap<String, Object>();
            duplicateResponse.put("ok", true);
            duplicateResponse.put("duplicate", true);
            duplicateResponse.put("incident_id", incidentId);
            duplicateResponse.put("replied", false);
            return duplicateResponse;
        }
        var result = new LinkedHashMap<String, Object>();
        result.put("ok", true);
        result.put(
            "duplicate",
            isTruthy(response.get("duplicate"))
                || isTruthy(response.get("deduplicated"))
        );
        result.put("incident_id", incidentId);
        result.put("replied", false);
        attachReply(
            result,
            replyClient,
            message.messageId(),
            buildReplyText(incidentId, settings.dashboardUrl())
        );
        return result;
    }

    private static void attachReply(
        Map<String, Object> result,
        FeishuReplyClient replyClient,
        String messageId,
        String text
    ) {
        if (replyClient == null) {
            return;
        }
        try {
            var replyId = replyClient.replyText(messageId, text);
            result.put("replied", true);
            if (replyId != null && !replyId.isEmpty()) {
                result.put("reply_message_id", replyId);
            }
        } catch (RuntimeException exception) {
            var message = exception.getMessage() == null
                ? ""
                : exception.getMessage();
            result.put(
                "reply_error",
                Redactor.redactText(
                    exception.getClass().getSimpleName() + ": " + message,
                    300
                )
            );
        }
    }

    private MessageParse normalizeMessage(FeishuEvent envelope) {
        if (!"event".equals(envelope.kind())) {
            return new MessageParse(null, "not_an_event");
        }
        if (
            !"im.message.receive_v1".equals(envelope.eventType())
        ) {
            return new MessageParse(null, "unsupported_event");
        }
        var event = envelope.event();
        if (
            !(event.get("sender") instanceof Map<?, ?> rawSender)
                || !(event.get("message") instanceof Map<?, ?> rawMessage)
        ) {
            return new MessageParse(
                null,
                "missing_sender_or_message"
            );
        }
        var sender = asMap(rawSender);
        var message = asMap(rawMessage);
        if (!"user".equals(sender.get("sender_type"))) {
            return new MessageParse(null, "not_a_user_sender");
        }
        if (!"text".equals(message.get("message_type"))) {
            return new MessageParse(
                null,
                "unsupported_message_type"
            );
        }
        if (!"group".equals(message.get("chat_type"))) {
            return new MessageParse(null, "not_a_group_message");
        }
        var messageId = stringValue(message.get("message_id")).strip();
        var chatId = stringValue(message.get("chat_id")).strip();
        var senderId = asMap(sender.get("sender_id"));
        var openId = stringValue(senderId.get("open_id")).strip();
        if (
            messageId.isEmpty()
                || chatId.isEmpty()
                || openId.isEmpty()
        ) {
            return new MessageParse(
                null,
                "missing_message_identity"
            );
        }
        if (
            !(message.get("mentions") instanceof List<?> mentions)
                || mentions.isEmpty()
        ) {
            return new MessageParse(null, "bot_not_mentioned");
        }
        var mentionIds = new LinkedHashSet<String>();
        for (var item : mentions) {
            if (item instanceof Map<?, ?> mention) {
                var id = mention.get("id");
                if (id instanceof Map<?, ?> idMap) {
                    mentionIds.add(stringValue(idMap.get("open_id")));
                }
            }
        }
        if (
            isTruthy(settings.feishuBotOpenId())
                && !mentionIds.contains(settings.feishuBotOpenId())
        ) {
            return new MessageParse(
                null,
                "other_bot_or_user_mentioned"
            );
        }
        Object contentValue;
        var rawContent = stringValue(message.get("content"));
        if (rawContent.isEmpty()) {
            rawContent = "{}";
        }
        try {
            contentValue = CODEC.parse(rawContent);
        } catch (RuntimeException exception) {
            return new MessageParse(
                null,
                "invalid_message_content"
            );
        }
        if (!(contentValue instanceof Map<?, ?> content)) {
            return new MessageParse(
                null,
                "invalid_message_content"
            );
        }
        if (!(content.get("text") instanceof String rawText)) {
            return new MessageParse(null, "missing_text");
        }
        var withoutMentions = MENTION_KEY.matcher(rawText)
            .replaceAll(" ");
        var text = WHITESPACE.matcher(withoutMentions)
            .replaceAll(" ")
            .strip();
        if (text.isEmpty()) {
            return new MessageParse(null, "empty_message");
        }
        text = NotificationTemplates.truncate(
            text,
            MAX_MESSAGE_CHARS
        );
        var chatAllow = settings.feishuAllowedChatIds();
        var userAllow = settings.feishuAllowedOpenIds();
        if (chatAllow.isEmpty() && userAllow.isEmpty()) {
            return new MessageParse(
                null,
                "allowlist_not_configured"
            );
        }
        if (!chatAllow.isEmpty() && !chatAllow.contains(chatId)) {
            return new MessageParse(null, "chat_not_allowed");
        }
        if (!userAllow.isEmpty() && !userAllow.contains(openId)) {
            return new MessageParse(null, "sender_not_allowed");
        }
        return new MessageParse(
            new FeishuMessage(
                NotificationTemplates.truncate(messageId, 128),
                NotificationTemplates.truncate(chatId, 128),
                NotificationTemplates.truncate(openId, 128),
                nullableCrop(sender.get("name"), 128),
                text,
                nullableCrop(message.get("create_time"), 32),
                nullableCrop(
                    stringValue(message.get("root_id")).strip(),
                    128
                ),
                nullableCrop(
                    stringValue(message.get("parent_id")).strip(),
                    128
                )
            ),
            ""
        );
    }

    public static String buildReplyText(
        String incidentId,
        String dashboardUrl
    ) {
        var link = DashboardLinks.incidentUrl(
            dashboardUrl,
            incidentId
        );
        return "已创建 Incident " + incidentId
            + "，dsh-pi 自动分诊已开始。\n"
            + "处理链接：" + link + "\n"
            + "继续追问（可复制）：@机器人 " + incidentId + " <提示词>\n"
            + "发送提示词会让 dsh-pi 重新分析并替代当前待审批方案，不代表批准。";
    }

    public static String buildGuidanceReplyText(
        String incidentId,
        String dashboardUrl
    ) {
        var link = DashboardLinks.incidentUrl(
            dashboardUrl,
            incidentId
        );
        return "已记录 Incident " + incidentId
            + " 的继续排查提示，dsh-pi 将重新分析。\n"
            + "处理链接：" + link + "\n"
            + "继续追问（可复制）：@机器人 " + incidentId
            + " <提示词>，或在本话题内 @机器人 <提示词>\n"
            + "发送提示词会替代当前待审批方案，不代表批准。";
    }

    private static String guidanceRequestId(String messageId) {
        var requestId = "feishu-guidance:" + messageId;
        if (requestId.length() <= 128) {
            return requestId;
        }
        try {
            var digest = MessageDigest.getInstance("SHA-256")
                .digest(messageId.getBytes(StandardCharsets.UTF_8));
            return "feishu-guidance:"
                + HexFormat.of().formatHex(digest).substring(0, 48);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(
                "SHA-256 is not available",
                exception
            );
        }
    }

    private static String guidanceErrorReason(ErrorCode code) {
        return switch (code) {
            case INCIDENT_NOT_FOUND -> "invalid_incident_reference";
            case INCIDENT_ALREADY_CLOSED -> "incident_closed";
            case INVALID_STATE_TRANSITION -> "incident_not_active";
            case VALIDATION_ERROR -> "invalid_guidance";
            case IDEMPOTENCY_CONFLICT -> "idempotency_conflict";
            default -> "guidance_rejected";
        };
    }

    private static Map<String, Object> ignored(String reason) {
        var response = new LinkedHashMap<String, Object>();
        response.put("ok", true);
        response.put("ignored", reason);
        return response;
    }

    private static Map<String, Object> asMap(Object value) {
        if (!(value instanceof Map<?, ?> map)) {
            return Map.of();
        }
        var result = new LinkedHashMap<String, Object>();
        map.forEach((key, item) -> result.put(String.valueOf(key), item));
        return result;
    }

    private static String stringValue(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    private static String firstNonEmpty(String... values) {
        for (var value : values) {
            if (value != null && !value.isEmpty()) {
                return value;
            }
        }
        return "";
    }

    private static String nullableCrop(Object value, int maxLength) {
        var text = stringValue(value);
        if (text.isEmpty()) {
            return null;
        }
        return NotificationTemplates.truncate(text, maxLength);
    }

    private static boolean isTruthy(Object value) {
        return NotificationTemplates.isTruthy(value);
    }

    private static String stripOrDefault(
        String value,
        String fallback
    ) {
        if (value == null || value.strip().isEmpty()) {
            return fallback;
        }
        return value.strip();
    }
}
