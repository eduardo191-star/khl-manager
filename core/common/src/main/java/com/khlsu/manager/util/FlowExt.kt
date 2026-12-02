package com.khlsu.manager.util

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn

/** Coroutine/Flow helpers shared by all ViewModels. */
object FlowExt {

    /** Standard WhileSubscribed(5000) stateIn configuration for ViewModels. */
    fun <T> Flow<T>.toState(
        scope: CoroutineScope,
        initial: T,
    ): StateFlow<T> = stateIn(
        scope = scope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = initial,
    )
}
