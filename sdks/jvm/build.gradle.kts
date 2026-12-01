plugins {
    `java-library`
    `maven-publish`
    signing
}

group = "io.github.fireemu"
version = "0.1.0"

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
    withJavadocJar()
    withSourcesJar()
}

repositories {
    maven { url = uri("https://maven-central.storage-download.googleapis.com/maven2") }
    mavenCentral()
}

dependencies {
    compileOnly("org.junit.jupiter:junit-jupiter-api:5.11.4")
    testImplementation("org.junit.jupiter:junit-jupiter-api:5.11.4")
    testRuntimeOnly("org.junit.jupiter:junit-jupiter-engine:5.11.4")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.11.4")
}

tasks.test {
    useJUnitPlatform()
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
            pom {
                name.set("Fireemu Testing")
                description.set("Zero-dependency Java/Kotlin Test World wrapper and JUnit 5 extension for Fireemu")
                url.set("https://fireemu.github.io/fireemu/")
                licenses {
                    license {
                        name.set("Apache-2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                    }
                }
                developers {
                    developer {
                        id.set("fireemu")
                        name.set("Fireemu contributors")
                        url.set("https://github.com/fireemu")
                    }
                }
                scm {
                    connection.set("scm:git:git://github.com/fireemu/fireemu.git")
                    developerConnection.set("scm:git:ssh://github.com/fireemu/fireemu.git")
                    url.set("https://github.com/fireemu/fireemu")
                }
            }
        }
    }
    repositories {
        maven {
            name = "staging"
            url = uri(layout.buildDirectory.dir("staging-deploy"))
        }
    }
}

signing {
    val signingKey: String? by project
    val signingPassword: String? by project
    isRequired = !signingKey.isNullOrBlank()
    if (!signingKey.isNullOrBlank()) {
        useInMemoryPgpKeys(signingKey, signingPassword ?: "")
        sign(publishing.publications["mavenJava"])
    }
}
