package dev.lanshi.aiops;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchRule;

@AnalyzeClasses(
    packages = "dev.lanshi.aiops",
    importOptions = ImportOption.DoNotIncludeTests.class
)
class ArchitectureTest {

    @ArchTest
    static final ArchRule domainMustNotDependOnOuterLayers = noClasses()
        .that().resideInAPackage("..domain..")
        .should().dependOnClassesThat().resideInAnyPackage(
            "..application..",
            "..contracts..",
            "..infrastructure..",
            "..interfaces..",
            "..workers..",
            "org.springframework.."
        );

    @ArchTest
    static final ArchRule infrastructureMustNotDependOnInterfaces = noClasses()
        .that().resideInAPackage("..infrastructure..")
        .should().dependOnClassesThat().resideInAnyPackage(
            "..interfaces..",
            "..workers.."
        );

    @ArchTest
    static final ArchRule contractsMustOnlyDependOnDomainAndExternalLibraries = noClasses()
        .that().resideInAPackage("..contracts..")
        .should().dependOnClassesThat().resideInAnyPackage(
            "..application..",
            "..infrastructure..",
            "..interfaces..",
            "..workers.."
        );
}
