package com.namu.dns

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import java.util.concurrent.TimeUnit

class SubscriptionUpdateWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {
    override suspend fun doWork(): Result {
        val cfg = runCatching { App.container.settings.current() }.getOrNull() ?: return Result.success()
        if (Actions.subscriptionSourceRows(cfg).none { it.enabled && it.url.isNotBlank() }) {
            return Result.success()
        }
        return try {
            val outcomes = Actions.refreshAllSubscriptions()
            for (o in outcomes) {
                if (!o.ok || o.nodes == 0) {
                    android.util.Log.w("NamuSubscription", "${o.name}: ${o.message}")
                }
            }
            // 只有“全部来源都失败且失败都是可恢复网络错误”才交给 WorkManager 退避；
            // 内容不合法的订阅保留旧节点和错误提示，等下个周期或手动刷新，
            // 不能当成临时断网反复重试。
            val failed = outcomes.filter { !it.ok }
            if (failed.isNotEmpty() && failed.all { it.retryable }) Result.retry() else Result.success()
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
            Result.retry()
        }
    }

    companion object {
        private const val NAME = "namu_subscription_update"

        fun schedule(context: Context) {
            val request = PeriodicWorkRequestBuilder<SubscriptionUpdateWorker>(6, TimeUnit.HOURS)
                .setConstraints(
                    Constraints.Builder()
                        .setRequiredNetworkType(NetworkType.CONNECTED)
                        .build(),
                )
                .build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                NAME,
                ExistingPeriodicWorkPolicy.UPDATE,
                request,
            )
        }
    }
}
