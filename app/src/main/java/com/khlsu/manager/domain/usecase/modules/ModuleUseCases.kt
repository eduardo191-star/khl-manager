package com.khlsu.manager.domain.usecase.modules

import android.net.Uri
import com.khlsu.manager.core.modules.Module
import com.khlsu.manager.core.modules.ModuleInstaller
import com.khlsu.manager.core.modules.ModuleRepository
import com.khlsu.manager.core.shell.ShellResult
import java.io.File

/** Lists installed modules with their ksud-compatible flags. */
class ListModulesUseCase(private val repository: ModuleRepository) {

    suspend operator fun invoke(): List<Module> = repository.list()
}

/** Toggles enable/disable or the remove mark of a module. */
class ChangeModuleStateUseCase(private val repository: ModuleRepository) {

    suspend operator fun invoke(module: Module, enabled: Boolean) =
        repository.setEnabled(module.id, enabled)

    suspend operator fun invokeMarkRemove(module: Module, remove: Boolean) =
        repository.markRemove(module.id, remove)
}

/** Runs a module's action.sh. */
class RunModuleActionUseCase(private val repository: ModuleRepository) {

    suspend operator fun invoke(module: Module): ShellResult = repository.runAction(module.id)
}

/**
 * Installs a module zip picked through SAF: copies it into the app cache,
 * validates module.prop and runs the ksud-compatible installer via root.
 */
class InstallModuleUseCase(
    private val context: android.content.Context,
    private val installer: ModuleInstaller,
) {

    sealed class Result {
        data class Success(val id: String, val log: String) : Result()
        data class Invalid(val reason: String) : Result()
        data class Failed(val log: String) : Result()
    }

    suspend operator fun invoke(
        uri: Uri,
        onLog: (String) -> Unit = {},
    ): Result {
        val local = File(context.cacheDir, "picked-module.zip")
        runCatching {
            context.contentResolver.openInputStream(uri)?.use { input ->
                local.outputStream().use { output -> input.copyTo(output) }
            } ?: return Result.Invalid("cannot read selected file")
        }.getOrElse { return Result.Invalid(it.message ?: "copy failed") }
        val validation = installer.validate(local)
            ?: return Result.Invalid("module.prop missing or id invalid")
        val result = installer.install(local, onLog)
        return if (result.success) {
            Result.Success(validation.id, result.output)
        } else {
            Result.Failed(result.output)
        }
    }
}
