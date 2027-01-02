# **Modern Java Engineering Standard**

## **现代 Java 工程开发规范**

# **MJES 1.0.0**

**Modern Java Engineering Standard**

现代 Java 统一工程开发标准

JDK 25 优先

JDK 21 兼容

Production Ready

| 属性   | 标准                                          |
| ---- | ------------------------------------------- |
| 标准名称 | Modern Java Engineering Standard            |
| 标准简称 | MJES                                        |
| 当前版本 | 1.0.0                                       |
| 首选版本 | JDK 25 LTS                                  |
| 兼容版本 | JDK 21 LTS                                  |
| 语言标准 | Modern Java                                 |
| 适用范围 | 所有 Java 新项目及持续维护项目                          |
| 规范级别 | MUST / MUST NOT / SHOULD / SHOULD NOT / MAY |
| 核心原则 | Modern by Default                           |

## **1. 规范目标与基本原则**

### **1.1 规范目标**

本规范旨在建立统一、现代化、可持续演进的 Java 工程开发标准，充分利用现代 Java 的语言能力、JVM 能力、并发模型、标准库及工程生态。

所有 Java 项目必须遵循以下核心要求：

1. 优先使用现代 Java 语言特性，提高代码表达能力、类型安全和可维护性。
2. 充分利用现代 JVM 能力，优化运行效率、内存管理和生产环境可观测性。
3. 采用现代并发模型，合理使用虚拟线程、异步执行和资源隔离。
4. 建立标准化工程结构、依赖管理、测试和 CI/CD 流程。
5. 将安全、性能、可观测性和可维护性纳入工程设计。
6. 禁止无理由沿用 JDK 8 时代的陈旧开发模式。
7. 禁止为了兼容旧版本而限制现代 Java 的合理使用。

### **1.2 核心原则**

| 原则                      | 说明             |
| ----------------------- | -------------- |
| Modern by Default       | 默认采用现代 Java 能力 |
| Type Safety             | 优先使用强类型和编译期约束  |
| Immutability            | 优先采用不可变数据模型    |
| Explicit Concurrency    | 并发模型明确、资源可控    |
| Resource Safety         | 所有资源具有明确生命周期   |
| Secure by Default       | 默认安全设计         |
| Observable by Default   | 具备生产级可观测性      |
| Testable by Design      | 架构设计必须支持自动化测试  |
| Performance by Evidence | 基于实际测量进行性能优化   |
| Maintainability First   | 优先保证长期可维护性     |

### **1.3 规范等级**

| 等级         | 含义              |
| ---------- | --------------- |
| MUST       | 强制执行            |
| MUST NOT   | 严禁使用            |
| SHOULD     | 推荐执行，例外情况需要合理说明 |
| SHOULD NOT | 不推荐使用，需要明确理由    |
| MAY        | 根据项目实际情况选择      |

所有 MUST 和 MUST NOT 规则应尽可能通过静态分析、构建配置和 CI 自动执行。

## **2. JDK 技术基线**

### **2.1 版本策略**

**JDK 25 为首选版本，JDK 21 为兼容版本。**

| 项目类型         | JDK 版本          | 要求                   |
| ------------ | --------------- | -------------------- |
| 全新项目         | JDK 25          | MUST 优先采用            |
| 现有现代项目       | JDK 21 / 25     | MUST 使用受支持版本         |
| Java 21 兼容项目 | JDK 21          | MUST 保证 API 和字节码兼容   |
| 实验性项目        | JDK 25          | MAY 使用隔离的 Preview 功能 |
| 遗留项目         | JDK 8 / 11 / 17 | SHOULD 制定升级计划        |

### **2.2 版本管理要求**

1. MUST 明确项目的 JDK 编译版本和运行版本。
2. MUST 使用固定版本的 JDK 发行版。
3. MUST 在 CI 中验证目标 JDK。
4. MUST 使用 `--release` 控制 Java 编译目标。
5. MUST 定期更新 JDK 安全补丁。
6. MUST NOT 在生产环境使用 Preview API。
7. MUST NOT 使用已移除的 API。
8. SHOULD 采用统一的 JDK 版本管理策略。

### **2.3 双版本兼容**

如果项目同时支持 JDK 21 和 JDK 25：

- 公共代码 MUST 使用 Java 21 兼容 API。
- MUST 使用 Java 21 作为公共编译基线。
- MUST 在 JDK 21 和 JDK 25 上分别执行构建及测试。
- JDK 25 专属能力 MUST 通过独立模块、适配层或独立发布版本管理。
- MUST NOT 将 JDK 25 专属 API 直接引入 Java 21 公共代码。

如果项目只支持 JDK 25，则 SHOULD 直接使用 JDK 25 作为编译基线，不应无理由限制在 Java 21 语言级别。

## **3. Java 语言规范**

### **3.1 类型声明**

1. MUST 使用明确的静态类型。
2. SHOULD 在类型显而易见时使用 `var`。
3. SHOULD 避免不必要的重复类型声明。
4. MUST 为公开 API 明确声明参数及返回类型。
5. MUST NOT 使用 Raw Type。
6. MUST NOT 无理由使用 `Object` 作为通用数据容器。
7. MUST NOT 通过不安全类型转换绕过类型系统。

推荐：

```java
var users = userRepository.findActiveUsers();

for (var user : users) {
    process(user);
}
```

不推荐：

```java
var a = getData();
var b = process(a);
var c = execute(b);
```

类型无法清晰推断时，应使用明确类型。

### **3.2 Record**

纯数据载体 MUST 优先使用 Record。

适用场景：

- DTO
- Value Object
- API Request / Response
- Event
- Task Result
- Configuration Snapshot

推荐：

```java
public record User(
    String id,
    String name,
    String email
) {}
```

要求：

1. MUST 优先使用 Record 表达简单不可变数据模型。
2. MUST NOT 为纯数据载体重复编写标准构造方法、Getter、`equals()`、`hashCode()` 和 `toString()`。
3. MUST NOT 将 Record 当作可变 JavaBean。
4. 对集合字段 MUST 根据需要进行防御性复制。
5. 复杂业务行为 SHOULD 使用独立领域对象实现。

### **3.3 Sealed Classes**

对于具有有限类型集合的领域模型，SHOULD 使用 Sealed Class 或 Sealed Interface。

```java
public sealed interface TaskResult
    permits TaskSuccess, TaskFailure, TaskTimeout {
}

public record TaskSuccess(String output)
    implements TaskResult {}

public record TaskFailure(String reason)
    implements TaskResult {}

public record TaskTimeout(long timeoutMs)
    implements TaskResult {}
```

适用场景：

- 任务状态
- 执行结果
- 业务事件
- 有限状态机
- 协议消息类型

### **3.4 Pattern Matching**

SHOULD 使用 Pattern Matching 替代传统的 `instanceof` 与强制类型转换。

推荐：

```java
if (obj instanceof String value) {
    process(value);
}
```

对于有限类型集合，SHOULD 使用 Switch Pattern Matching：

```java
static String describe(Object value) {
    return switch (value) {
        case String s -> "String: " + s;
        case Integer i -> "Integer: " + i;
        case Double d -> "Double: " + d;
        case null -> "Null";
        default -> "Unknown";
    };
}
```

### **3.5 Switch Expressions**

MUST 优先使用 Switch Expression 表达具有返回值的分支逻辑。

```java
var level = switch (priority) {
    case HIGH -> "P1";
    case MEDIUM -> "P2";
    case LOW -> "P3";
};
```

对于有限类型集合，SHOULD 保持分支穷尽性，避免无意义的 `default` 隐藏新增类型。

### **3.6 Lambda 与 Stream**

1. SHOULD 使用 Lambda 表达简单行为。
2. SHOULD 使用 Stream 实现声明式数据转换。
3. MUST 保证 Stream 操作具有明确的副作用边界。
4. MUST NOT 在 Stream 中隐藏复杂业务流程。
5. MUST NOT 无理由使用 Parallel Stream 实现复杂并发任务。
6. MUST NOT 在 Stream 中执行难以控制的阻塞 I/O。
7. 对复杂流水线 SHOULD 提取具名方法。
8. Java 25 项目 MAY 使用正式发布的 Stream Gatherers。

推荐：

```java
var activeUsers = users.stream()
    .filter(User::active)
    .map(User::id)
    .toList();
```

### **3.7 Optional**

1. SHOULD 使用 Optional 表达可能不存在的返回值。
2. SHOULD 优先使用 `map()`、`flatMap()`、`orElseGet()`。
3. MUST NOT 未检查就调用 `Optional.get()`。
4. MUST NOT 将 Optional 作为普通实体字段的默认设计。
5. MUST NOT 将 Optional 作为方法参数的默认设计。

### **3.8 Text Blocks**

多行 SQL、JSON、HTML、Prompt 和其他文本内容 SHOULD 使用 Text Blocks。

```java
var prompt = """
    You are an execution agent.

    Task:
    %s

    Return a structured result.
    """.formatted(task);
```

动态 SQL MUST 使用参数绑定，禁止通过字符串拼接处理外部输入。

### **3.9 Java 25 特性**

JDK 25 项目 SHOULD 优先评估正式发布的新特性：

| 特性                          | 状态      | 规范            |
| --------------------------- | ------- | ------------- |
| Module Import Declarations  | 正式      | MAY           |
| Compact Source Files        | 正式      | 限定场景使用        |
| Flexible Constructor Bodies | 正式      | 按需使用          |
| Scoped Values               | 正式      | SHOULD 评估     |
| Primitive Types in Patterns | Preview | MUST NOT 用于生产 |
| 其他 Preview API              | Preview | MUST NOT 用于生产 |

普通企业项目 SHOULD 优先采用显式 import，避免过度使用模块导入。

## **4. 面向对象与架构设计规范**

### **4.1 类设计**

1. MUST 遵循单一职责原则。
2. SHOULD 优先组合而非继承。
3. SHOULD 优先不可变对象。
4. MUST 控制公开 API 的范围。
5. MUST 明确业务逻辑与基础设施职责。
6. MUST NOT 创建职责不明确的万能工具类。
7. MUST NOT 过度使用静态方法和全局状态。
8. MUST NOT 为了设计模式而增加不必要的抽象。

### **4.2 不可变性**

优先级：

```plaintext
Immutable Object
       |
       v
Record / Final Class
       |
       v
Mutable Object
```

推荐：

```java
public final class RetryPolicy {

    private final int maxAttempts;
    private final Duration delay;

    public RetryPolicy(
        int maxAttempts,
        Duration delay
    ) {
        if (maxAttempts < 1) {
            throw new IllegalArgumentException(
                "maxAttempts must be positive"
            );
        }

        this.maxAttempts = maxAttempts;
        this.delay = Objects.requireNonNull(delay);
    }
}
```

### **4.3 架构分层**

推荐依赖结构：

```plaintext
Presentation
     |
     v
Application
     |
     v
Domain
     ^
     |
Infrastructure
```

| 层级             | 职责              |
| -------------- | --------------- |
| Presentation   | HTTP、RPC、CLI 接口 |
| Application    | 用例编排、事务边界       |
| Domain         | 核心业务模型与规则       |
| Infrastructure | 数据库、消息队列、外部服务   |

要求：

1. MUST 保持依赖方向清晰。
2. MUST 避免领域层直接依赖 Web、数据库框架。
3. SHOULD 使用依赖倒置原则隔离外部系统。
4. SHOULD 根据业务边界组织模块。
5. MUST NOT 为简单项目引入不必要的复杂分层。

### **4.4 包命名**

统一采用反向域名、小写命名。

```plaintext
dev.lanshi.project
```

推荐按业务功能组织：

```plaintext
dev.lanshi.project
├── user
│   ├── api
│   ├── application
│   ├── domain
│   └── infrastructure
├── task
│   ├── api
│   ├── application
│   ├── domain
│   └── infrastructure
└── shared
```

禁止创建无限扩张的 `common`、`utils`、`manager` 等大杂烩模块。

## **5. 并发与异步编程规范**

### **5.1 Virtual Threads**

对于高并发、阻塞式 I/O 场景，SHOULD 优先评估 Virtual Threads。

```java
try (var executor =
         Executors.newVirtualThreadPerTaskExecutor()) {

    var futures = tasks.stream()
        .map(task -> executor.submit(
            () -> execute(task)
        ))
        .toList();

    for (var future : futures) {
        var result = future.get();
        process(result);
    }
}
```

要求：

1. MUST 明确任务超时。
2. MUST 明确异常传播机制。
3. MUST 控制数据库连接池、HTTP 连接池等有限资源。
4. MUST 实施外部 API 限流。
5. MUST 正确处理任务取消和执行中断。
6. MUST NOT 使用固定大小线程池来限制虚拟线程数量。
7. MUST NOT 将虚拟线程视为 CPU 性能加速技术。
8. MUST NOT 无限制创建外部请求。
9. SHOULD 优先采用每任务一个虚拟线程的执行模型。

### **5.2 CPU 密集型任务**

对于以下任务：

- AI 推理
- 图像处理
- 数据压缩
- 数学计算
- 大规模计算

SHOULD 使用受控 Platform Thread Pool。

```java
var executor = Executors.newFixedThreadPool(
    Runtime.getRuntime().availableProcessors()
);
```

生产代码 SHOULD 使用明确配置的 `ThreadPoolExecutor`，定义：

- 核心线程数
- 最大线程数
- 队列容量
- 拒绝策略
- 线程工厂
- 关闭策略

### **5.3 CompletableFuture**

1. MUST 明确异步任务使用的 Executor。
2. MUST 处理异步执行异常。
3. MUST 为外部调用设置超时。
4. MUST 控制异步任务提交数量。
5. SHOULD 避免无边界使用公共 ForkJoinPool。
6. SHOULD 优先使用清晰、可组合的异步链路。

```java
var future = CompletableFuture
    .supplyAsync(this::loadData, ioExecutor)
    .thenApply(this::transform)
    .orTimeout(5, TimeUnit.SECONDS)
    .exceptionally(this::handleFailure);
```

### **5.4 Structured Concurrency**

JDK 21 和 JDK 25 中的 Structured Concurrency 仍属于 Preview API。

要求：

1. SHOULD 采用结构化并发的设计思想。
2. MUST NOT 在生产环境默认启用 Preview API。
3. MAY 在独立实验模块中验证。
4. 正式采用前 MUST 核实对应 JDK 版本的 API 状态。

### **5.5 Scoped Values**

JDK 25 中 Scoped Values 已正式发布。

对于有明确生命周期的不可变上下文，SHOULD 优先评估 Scoped Values。

适用场景：

- Request Context
- Trace Context
- 安全身份上下文
- 任务执行上下文

不得将 Scoped Values 视为所有 ThreadLocal 场景的直接替代品。

## **6. 内存与资源管理规范**

### **6.1 资源管理**

1. MUST 使用 try-with-resources 管理可关闭资源。
2. MUST 明确文件、连接、线程池和原生内存的生命周期。
3. MUST NOT 依赖 GC 释放外部资源。
4. MUST 避免资源泄漏。

### **6.2 集合管理**

1. SHOULD 使用 `List.of()`、`Set.of()`、`Map.of()` 创建不可变集合。
2. SHOULD 使用 `List.copyOf()`、`Set.copyOf()` 实现防御性复制。
3. MUST 明确集合的可变性约定。
4. MUST 避免不必要的集合复制。

### **6.3 内存优化**

1. SHOULD 避免无意义对象分配。
2. SHOULD 根据实际场景使用基本类型。
3. SHOULD 使用 JFR 进行内存分析。
4. MUST 基于实际性能数据进行优化。
5. MUST NOT 无理由引入对象池。
6. MUST NOT 无理由使用 `Unsafe`。
7. MUST NOT 无理由使用堆外内存。

### **6.4 GC 策略**

| 场景     | 推荐方案             |
| ------ | ---------------- |
| 通用业务应用 | G1 GC            |
| 低延迟应用  | 评估 ZGC           |
| 高吞吐批处理 | G1 / Parallel GC |
| 特殊内存场景 | 基准测试后决定          |

JDK 25 中 Generational ZGC 已默认启用，但项目仍应根据实际负载评估 GC 策略。

MUST NOT 对所有项目强制使用同一套 GC 参数。

## **7. 异常处理规范**

### **7.1 异常分类**

```plaintext
Exception
├── BusinessException
│   ├── UserNotFoundException
│   └── InvalidTaskException
│
└── InfrastructureException
    ├── DatabaseException
    └── ExternalServiceException
```

### **7.2 强制要求**

1. MUST 使用明确的异常类型。
2. MUST 保留原始异常 Cause。
3. MUST 在适当边界统一处理异常。
4. MUST 对外部调用设置超时。
5. MUST 区分业务失败和系统故障。
6. MUST NOT 使用空 catch。
7. MUST NOT 使用异常控制正常业务流程。
8. MUST NOT 无理由捕获 `Throwable`。
9. MUST NOT 重复记录同一个异常。
10. MUST NOT 将内部堆栈直接返回给外部用户。

推荐：

```java
try {
    externalService.execute(task);
} catch (ExternalServiceException exception) {
    throw new TaskExecutionException(
        "Task execution failed: " + task.id(),
        exception
    );
}
```

### **7.3 业务结果建模**

可预期业务结果 SHOULD 使用明确类型表示。

```java
public sealed interface ExecutionResult
    permits ExecutionSuccess, ExecutionFailure {
}

public record ExecutionSuccess(String output)
    implements ExecutionResult {}

public record ExecutionFailure(
    String code,
    String message
) implements ExecutionResult {}
```

## **8. API 与数据处理规范**

### **8.1 HTTP API**

1. MUST 使用符合语义的 HTTP 方法和状态码。
2. MUST 统一错误响应格式。
3. MUST 设置请求超时。
4. MUST 校验外部输入。
5. MUST 限制分页大小。
6. MUST 对公共 API 进行版本管理。
7. SHOULD 使用 OpenAPI 描述接口。

### **8.2 数据模型**

1. SHOULD 使用 Record 表示简单 API DTO。
2. MUST 避免直接暴露数据库实体。
3. MUST 明确字段可空性。
4. MUST 明确数据序列化契约。
5. MUST 对敏感字段进行脱敏。
6. MUST 保证 API 向后兼容策略明确。

### **8.3 日期和时间**

MUST 使用 `java.time`。

| 场景    | 类型             |
| ----- | -------------- |
| 时间点   | Instant        |
| 带时区时间 | ZonedDateTime  |
| 带偏移时间 | OffsetDateTime |
| 日期    | LocalDate      |
| 本地时间  | LocalTime      |
| 时间间隔  | Duration       |
| 日历周期  | Period         |

MUST NOT 在新业务代码中将 `Date`、`Calendar` 作为核心时间模型。

### **8.4 HTTP Client**

优先评估 JDK 内置 HttpClient 或成熟的第三方 HTTP 框架。

```java
var client = HttpClient.newHttpClient();

var request = HttpRequest.newBuilder()
    .uri(URI.create("https://example.com"))
    .timeout(Duration.ofSeconds(10))
    .GET()
    .build();

var response = client.send(
    request,
    HttpResponse.BodyHandlers.ofString()
);
```

MUST 明确配置超时、连接管理和异常处理。

## **9. 安全开发规范**

安全规范为强制要求。

| 领域   | 要求                             |
| ---- | ------------------------------ |
| 密钥管理 | MUST 使用 Secret Manager 或安全环境注入 |
| SQL  | MUST 使用参数绑定                    |
| 输入校验 | MUST 在信任边界执行                   |
| 反序列化 | MUST 限制不可信数据类型                 |
| 身份认证 | MUST 使用成熟认证机制                  |
| 权限管理 | MUST 遵循最小权限原则                  |
| 通信安全 | MUST 对敏感通信启用 TLS               |
| 日志安全 | MUST 脱敏 Token、密码和敏感信息          |
| 依赖安全 | MUST 执行漏洞扫描                    |
| 文件操作 | MUST 防止路径穿越                    |
| 反射   | SHOULD 限制不必要的动态访问              |
| 命令执行 | MUST 防止命令注入                    |

禁止：

```java
Runtime.getRuntime().exec(
    "sh -c " + userInput
);
```

需要调用外部进程时，应使用 `ProcessBuilder` 分离命令和参数，并进行输入校验、超时控制及资源管理。

## **10. 日志与可观测性规范**

### **10.1 日志**

1. MUST 使用 SLF4J 等日志门面。
2. MUST 使用结构化日志。
3. MUST 统一 Trace ID、Request ID。
4. MUST 使用正确的日志级别。
5. MUST 记录关键业务操作和异常。
6. MUST NOT 使用 `System.out.println()` 代替生产日志。
7. MUST NOT 输出密钥和敏感数据。

推荐：

```java
private static final Logger log =
    LoggerFactory.getLogger(TaskService.class);

log.info(
    "Task execution completed: taskId={}, durationMs={}",
    taskId,
    duration.toMillis()
);
```

### **10.2 日志级别**

| 等级    | 用途        |
| ----- | --------- |
| TRACE | 细粒度诊断     |
| DEBUG | 调试信息      |
| INFO  | 正常业务事件    |
| WARN  | 可恢复异常和风险  |
| ERROR | 执行失败和系统故障 |

### **10.3 可观测性**

推荐技术组合：

```plaintext
Application
    |
    +-- Micrometer
    |
    +-- OpenTelemetry
    |
    +-- Prometheus
    |
    +-- Grafana
    |
    +-- JFR / JDK Mission Control
```

生产应用 MUST 具备必要的健康检查、指标监控、优雅关闭和资源耗尽保护。

核心监控指标：

- JVM Heap / Non-Heap
- GC Pause
- Thread Count
- Virtual Thread 使用情况
- CPU Usage
- Request Latency
- Error Rate
- Connection Pool
- Queue Depth

## **11. 工程结构规范**

### **11.1 标准目录**

```plaintext
modern-java-project/
├── pom.xml
├── mvnw
├── .mvn/
├── README.md
├── LICENSE
├── CONTRIBUTING.md
├── .gitignore
├── .editorconfig
│
├── src/
│   ├── main/
│   │   ├── java/
│   │   │   └── dev/lanshi/project/
│   │   │       ├── api/
│   │   │       ├── application/
│   │   │       ├── domain/
│   │   │       ├── infrastructure/
│   │   │       └── ProjectApplication.java
│   │   │
│   │   └── resources/
│   │       ├── application.yml
│   │       └── logback-spring.xml
│   │
│   └── test/
│       ├── java/
│       └── resources/
│
├── docs/
│   ├── architecture/
│   ├── development/
│   └── decisions/
│
└── .github/
    └── workflows/
        └── ci.yml
```

### **11.2 多模块工程**

大型项目 MAY 使用 Maven 多模块结构：

```plaintext
project/
├── project-api/
├── project-application/
├── project-domain/
├── project-infrastructure/
├── project-bootstrap/
└── pom.xml
```

要求：

1. MUST 明确模块职责。
2. MUST 避免循环依赖。
3. MUST 控制模块间 API 暴露。
4. SHOULD 使用架构测试验证依赖关系。
5. MUST NOT 为简单项目过度拆分模块。

## **12. 代码风格规范**

建议以 Google Java Style Guide 为基础。

| 项目      | 标准               |
| ------- | ---------------- |
| 缩进      | 4 个空格            |
| 行宽      | 建议 100～120 字符    |
| 类名      | UpperCamelCase   |
| 方法名     | lowerCamelCase   |
| 常量      | UPPER_SNAKE_CASE |
| 包名      | 全小写              |
| 泛型      | 明确类型参数           |
| import  | 显式导入             |
| 注释      | 解释 Why，而非重复 What |
| Javadoc | 公共 API 提供必要文档    |
| 字符编码    | UTF-8            |
| 换行      | LF               |

### **12.1 命名**

推荐：

```java
public class TaskExecutionService {

    private static final int DEFAULT_TIMEOUT_SECONDS = 30;

    public TaskResult executeTask(TaskRequest request) {
        // ...
    }
}
```

MUST NOT 使用无意义变量名、拼音命名或不明确的业务缩写。

## **13. 测试规范**

### **13.1 测试技术栈**

| 测试类型   | 推荐工具                      |
| ------ | ------------------------- |
| 单元测试   | JUnit 5                   |
| Mock   | Mockito                   |
| 参数化测试  | JUnit Parameterized Tests |
| 集成测试   | Testcontainers            |
| API 测试 | REST Assured              |
| 性能测试   | JMH                       |
| 架构测试   | ArchUnit                  |
| 覆盖率    | JaCoCo                    |

### **13.2 测试要求**

1. MUST 为核心业务逻辑编写单元测试。
2. MUST 为关键外部依赖编写集成测试。
3. MUST 为 Bug 修复添加回归测试。
4. MUST 对并发代码测试竞态、超时和取消行为。
5. MUST 测试关键 API 的输入边界。
6. SHOULD 使用 Testcontainers 验证真实基础设施行为。
7. SHOULD 使用 JMH 测量重要性能路径。

### **13.3 覆盖率目标**

| 范围                | 建议目标  |
| ----------------- | ----- |
| 核心领域逻辑            | ≥ 90% |
| Application Layer | ≥ 80% |
| API Layer         | ≥ 70% |
| 全项目行覆盖率           | ≥ 80% |

覆盖率不能代替测试质量，禁止单纯为了指标编写无效测试。

## **14. 构建与依赖管理规范**

### **14.1 构建工具**

MUST 统一使用 Maven 或 Gradle。

MUST 使用 Wrapper 固定构建工具版本。

### **14.2 依赖管理**

1. MUST 固定所有依赖版本。
2. SHOULD 使用 BOM 统一管理相关依赖。
3. MUST NOT 使用动态版本。
4. MUST NOT 引入无必要的重复依赖。
5. MUST 定期检查依赖漏洞。
6. MUST 审查关键依赖许可证。
7. SHOULD 定期清理未使用依赖。

### **14.3 Maven 编译基线**

```xml
<properties>
    <maven.compiler.release>25</maven.compiler.release>
    <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>
    <project.reporting.outputEncoding>UTF-8</project.reporting.outputEncoding>
</properties>

<build>
    <plugins>
        <plugin>
            <groupId>org.apache.maven.plugins</groupId>
            <artifactId>maven-compiler-plugin</artifactId>
            <version>${maven.compiler.version}</version>
            <configuration>
                <release>${maven.compiler.release}</release>
                <parameters>true</parameters>
            </configuration>
        </plugin>
    </plugins>
</build>
```

其中 `maven.compiler.version` MUST 在统一版本管理中定义为经过验证的固定版本。

JDK 21 兼容项目将 `maven.compiler.release` 设置为 `21`。

### **14.4 静态质量工具**

| 工具                     | 用途      |
| ---------------------- | ------- |
| Checkstyle             | 代码风格    |
| SpotBugs               | 静态缺陷检测  |
| Error Prone            | 编译期错误检测 |
| PMD                    | 代码质量    |
| JaCoCo                 | 测试覆盖率   |
| OWASP Dependency-Check | 依赖漏洞    |
| Maven Enforcer         | 版本和依赖约束 |

组织级 CI MUST 覆盖格式、静态分析、测试和依赖安全检查。

## **15. CI/CD 规范**

### **15.1 标准 CI 流程**

Pull RequestFormat CheckCompileCheckstyleStatic AnalysisUnit TestsIntegration TestsDependency Security ScanCoverage CheckBuild ArtifactContainer BuildMerge Approval

### **15.2 强制检查**

| 检查项     | 要求          |
| ------- | ----------- |
| Java 编译 | MUST        |
| 代码格式    | MUST        |
| 单元测试    | MUST        |
| 静态分析    | MUST        |
| 依赖安全扫描  | MUST        |
| 覆盖率检查   | MUST        |
| 集成测试    | SHOULD      |
| 容器构建    | 部署型项目 MUST  |
| SBOM 生成 | SHOULD      |
| 性能回归    | 关键系统 SHOULD |

### **15.3 JDK 矩阵**

双版本项目：

```yaml
strategy:
  matrix:
    java: [21, 25]
```

仅支持 JDK 25 的项目：

```yaml
strategy:
  matrix:
    java: [25]
```

所有受支持版本 MUST 独立通过构建和测试。

### **15.4 合并规范**

1. MUST 通过所有 Required Checks。
2. MUST 至少获得一名非提交者的代码审查。
3. MUST 解决阻断性 Review Comment。
4. SHOULD 使用 Conventional Commits。
5. MUST 保证主分支始终可构建、可测试。

## **16. Docker 与生产运行规范**

### **16.1 容器规范**

1. MUST 使用受支持的 JDK/JRE 发行版。
2. MUST 固定基础镜像版本或 Digest。
3. MUST 使用非 root 用户运行。
4. MUST NOT 在镜像中存储密钥。
5. MUST 明确容器内存和 CPU 限制。
6. MUST 提供健康检查。
7. MUST 支持优雅关闭。

### **16.2 JVM 参数**

禁止无依据地统一配置所有 JVM 参数。

G1 GC 示例：

```bash
java \
  -XX:+UseG1GC \
  -Xlog:gc*:stdout:time,level,tags \
  -jar application.jar
```

生产环境 MUST 根据实际负载、容器限制和性能数据确定 JVM 参数。

### **16.3 优雅关闭**

MUST：

1. 停止接收新请求。
2. 等待正在执行的任务完成或超时。
3. 关闭线程池。
4. 释放数据库连接。
5. 释放其他外部资源。
6. 保证关闭过程具有明确的超时边界。

## **17. JDK 21 与 JDK 25 特性兼容矩阵**

| 特性                          | JDK 21  | JDK 25  | 规范要求          |
| --------------------------- | ------- | ------- | ------------- |
| Record                      | 正式      | 正式      | MUST 掌握       |
| Sealed Classes              | 正式      | 正式      | SHOULD 使用     |
| Pattern Matching Switch     | 正式      | 正式      | SHOULD 使用     |
| Record Patterns             | 正式      | 正式      | SHOULD 使用     |
| Virtual Threads             | 正式      | 正式      | SHOULD 评估     |
| HttpClient                  | 正式      | 正式      | SHOULD 评估     |
| FFM API                     | 正式      | 正式      | 按需使用          |
| Scoped Values               | Preview | 正式      | JDK 25 优先评估   |
| Structured Concurrency      | Preview | Preview | 暂不用于生产        |
| Module Import Declarations  | 不支持     | 正式      | MAY 使用        |
| Compact Source Files        | 不支持     | 正式      | 限定场景          |
| Flexible Constructor Bodies | 不支持     | 正式      | 按需使用          |
| Primitive Patterns          | 不支持     | Preview | MUST NOT 用于生产 |

**兼容原则：**

- 公共代码优先采用 Java 21 和 Java 25 均正式支持的 API。
- JDK 25 专属特性必须进行版本隔离。
- Preview API 不属于生产兼容契约。
- MUST 以目标 JDK 官方发布说明为准。

## **18. 旧式 Java 开发模式限制清单**

禁止无理由沿用以下 JDK 8 时代的开发方式。

| 旧式模式                    | 现代替代方案             | 规范               |
| ----------------------- | ------------------ | ---------------- |
| `Date` / `Calendar`     | `java.time`        | MUST NOT 用于新核心代码 |
| 大量 POJO 数据载体            | Record             | SHOULD 替代        |
| `instanceof` 后强转        | Pattern Matching   | SHOULD 替代        |
| 传统 Switch 赋值            | Switch Expression  | SHOULD 替代        |
| 手工不可变集合包装               | `List.copyOf()` 等  | SHOULD 优先        |
| 手工资源关闭                  | try-with-resources | MUST 替代          |
| 大量 I/O Platform Threads | Virtual Threads    | SHOULD 评估        |
| 无界线程池                   | 受控执行器              | MUST NOT         |
| `System.out.println()`  | SLF4J              | MUST 替代          |
| 空 catch                 | 明确异常处理             | MUST NOT         |
| Raw Type                | 泛型                 | MUST NOT         |
| 无检查的 `Optional.get()`   | Optional 组合操作      | MUST NOT         |
| 无依据使用 Unsafe            | 标准 API / FFM       | SHOULD NOT       |
| 新增 JNI 集成               | FFM                | SHOULD 评估        |
| Parallel Stream 复杂并发    | 显式 Executor        | SHOULD 替代        |
| 字符串拼接 SQL               | 参数绑定               | MUST NOT         |
| ThreadLocal 通用上下文       | Scoped Values      | SHOULD 评估        |

允许在合理的兼容性、性能或第三方依赖场景下保留旧 API，但 MUST 说明原因，并控制使用范围。

## **19. 工程合规性检查**

所有 Java 项目 MUST 在代码审查和 CI 阶段执行本规范。

| 检查领域 | 合规要求                 |
| ---- | -------------------- |
| 技术基线 | JDK 25 优先，JDK 21 兼容  |
| 语言能力 | 合理使用现代语言特性           |
| 类型安全 | 禁止 Raw Type 和不安全类型转换 |
| 不可变性 | 优先 Record 和不可变对象     |
| 架构设计 | 职责明确、依赖方向清晰          |
| 并发模型 | I/O 与 CPU 任务采用合理并发策略 |
| 资源管理 | 资源生命周期明确             |
| 异常处理 | 无空 catch，异常传播清晰      |
| 安全开发 | 输入校验、参数绑定、密钥保护       |
| 日志监控 | 结构化日志和生产级可观测性        |
| 测试质量 | 单元、集成和回归测试           |
| 依赖管理 | 固定版本和安全扫描            |
| 代码质量 | 格式化、静态分析和 CI         |
| 生产部署 | 容器安全、资源限制、优雅关闭       |

对于强制规范，MUST 通过自动化质量门禁执行；无法自动化的规则 MUST 纳入 Code Review。

## **20. 规范实施与版本演进**

### **20.1 新项目**

新项目 MUST 从项目初始化阶段采用本规范：

1. 选择 JDK 25。
2. 配置 Maven 或 Gradle Wrapper。
3. 配置统一代码格式。
4. 配置静态分析。
5. 配置自动化测试。
6. 配置依赖安全扫描。
7. 配置 CI/CD。
8. 建立架构和技术决策文档。

### **20.2 现有项目**

现有项目 SHOULD 按以下顺序完成现代化：

1. JDK 版本升级。
2. 第三方依赖升级。
3. 编译和运行兼容性修复。
4. 旧式 API 迁移。
5. 现代语言特性改造。
6. 并发模型升级。
7. JVM 参数及 GC 优化。
8. 测试与可观测性完善。

迁移过程中 MUST 保证功能正确性和回归测试通过。

### **20.3 规范版本管理**

采用语义化版本：

| 版本变更  | 说明             |
| ----- | -------------- |
| MAJOR | 重大规范调整或不兼容变更   |
| MINOR | 新增规范和能力        |
| PATCH | 文字修正、规则澄清和错误修复 |

规范 MUST 持续跟踪 Java LTS 版本、JEP、JVM 演进、安全公告和主流工程生态。

## **21. 最终标准声明**

**Modern Java Engineering Standard 的最终执行原则：**

1. **JDK 25 First**：所有新项目优先使用 JDK 25 LTS。
2. **JDK 21 Compatible**：需要双版本支持的项目必须保证 Java 21 兼容性。
3. **Modern Language**：采用 Record、Sealed Classes、Pattern Matching、Switch Expressions 等现代语言能力。
4. **Modern JVM**：充分利用现代 GC、JFR、容器感知和 JVM 诊断能力。
5. **Modern Concurrency**：优先评估 Virtual Threads，明确 CPU 和 I/O 任务的执行模型。
6. **Type Safety**：优先使用强类型、不可变模型和编译期约束。
7. **Secure by Default**：安全要求必须进入架构设计和自动化检查。
8. **Production Ready**：必须具备测试、日志、监控、资源管理和优雅关闭能力。
9. **Automation First**：尽可能通过构建工具、静态分析和 CI 自动执行规范。
10. **No Legacy by Default**：禁止无理由沿用 JDK 8 时代的陈旧开发模式。

**本规范适用于所有新建 Java 工程及持续演进的 Java 项目，是统一的工程开发、代码审查、质量控制和技术选型依据。**
