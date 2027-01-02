# Unified AIOps Platform — Java implementation

Modern Java migration of the Python platform, following
[`docs/MJES_v1.0.md`](../docs/MJES_v1.0.md) (JDK 25, records/sealed types,
layered architecture, SLF4J, JUnit 5, Maven wrapper).

## Build and test

```bash
cd java
./mvnw test
./mvnw verify
```

## Migration state

The Python implementation remains the production baseline while the Java
implementation is ported incrementally. See
[`docs/plans/implementation/09-java-migration.md`](../docs/plans/implementation/09-java-migration.md)
for the module mapping and phase plan.
