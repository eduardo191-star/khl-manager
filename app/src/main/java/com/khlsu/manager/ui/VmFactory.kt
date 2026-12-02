package com.khlsu.manager.ui

import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import com.khlsu.manager.KhlApp

/**
 * Single ViewModel factory helper used by every screen: grabs the app graph
 * and builds the ViewModel from it. Avoids one bespoke factory per screen.
 */
object VmFactory {

    @Composable
    fun <VM : ViewModel> create(builder: (KhlApp.Graph) -> VM): ViewModelProvider.Factory {
        val context = LocalContext.current
        val graph = (context.applicationContext as KhlApp).graph
        return object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T =
                builder(graph) as T
        }
    }
}
