/****************************************************************************
** Meta object code from reading C++ file 'studio_backend.hpp'
**
** Created by: The Qt Meta Object Compiler version 69 (Qt 6.10.2)
**
** WARNING! All changes made in this file will be lost!
*****************************************************************************/

#include "../../../../../ui/qt6_command_center/include/studio/studio_backend.hpp"
#include <QtNetwork/QSslError>
#include <QtCore/qmetatype.h>

#include <QtCore/qtmochelpers.h>

#include <memory>


#include <QtCore/qxptype_traits.h>
#if !defined(Q_MOC_OUTPUT_REVISION)
#error "The header file 'studio_backend.hpp' doesn't include <QObject>."
#elif Q_MOC_OUTPUT_REVISION != 69
#error "This file was generated using the moc from 6.10.2. It"
#error "cannot be used with the include files from this version of Qt."
#error "(The moc has changed too much.)"
#endif

#ifndef Q_CONSTINIT
#define Q_CONSTINIT
#endif

QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
QT_WARNING_DISABLE_GCC("-Wuseless-cast")
namespace {
struct qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t {};
} // unnamed namespace

template <> constexpr inline auto sentinel_studio::StudioBackend::qt_create_metaobjectdata<qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t>()
{
    namespace QMC = QtMocConstants;
    QtMocHelpers::StringRefStorage qt_stringData {
        "sentinel_studio::StudioBackend",
        "managerAddrChanged",
        "",
        "stateUpdated",
        "telemetrySampled",
        "tick",
        "latencyUs",
        "cbfMarginScaled",
        "copilotUpdated",
        "onTelemetryTick",
        "onSlowPollTick",
        "pollManagerNow",
        "sendCopilotPrompt",
        "prompt",
        "launchForgeFinetune",
        "profile",
        "epochs",
        "exportForensicDossier",
        "fileUrl",
        "managerAddr",
        "connected",
        "activeSeats",
        "licensedSeats",
        "totalIncidents",
        "totalRawAlerts",
        "compressionRatio",
        "trismUparPct",
        "trismBlocked",
        "trismPrompts",
        "slabIntact",
        "slabRecords",
        "slabHead",
        "latestOpenVinoUs",
        "latestCbfMargin",
        "totalXdpDrops",
        "totalWxKills",
        "totalCbfBlocks",
        "totalHoneynetLures",
        "maxLatencyAxis",
        "sampleTick",
        "fleetNodes",
        "QVariantList",
        "incidents",
        "forgeEpochs",
        "otaStatus",
        "QVariantMap",
        "slabRecordsList",
        "complianceFrameworks",
        "complianceOverallPct",
        "copilotLog",
        "statusBanner"
    };

    QtMocHelpers::UintData qt_methods {
        // Signal 'managerAddrChanged'
        QtMocHelpers::SignalData<void()>(1, 2, QMC::AccessPublic, QMetaType::Void),
        // Signal 'stateUpdated'
        QtMocHelpers::SignalData<void()>(3, 2, QMC::AccessPublic, QMetaType::Void),
        // Signal 'telemetrySampled'
        QtMocHelpers::SignalData<void(int, double, double)>(4, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::Int, 5 }, { QMetaType::Double, 6 }, { QMetaType::Double, 7 },
        }}),
        // Signal 'copilotUpdated'
        QtMocHelpers::SignalData<void()>(8, 2, QMC::AccessPublic, QMetaType::Void),
        // Slot 'onTelemetryTick'
        QtMocHelpers::SlotData<void()>(9, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'onSlowPollTick'
        QtMocHelpers::SlotData<void()>(10, 2, QMC::AccessPrivate, QMetaType::Void),
        // Method 'pollManagerNow'
        QtMocHelpers::MethodData<void()>(11, 2, QMC::AccessPublic, QMetaType::Void),
        // Method 'sendCopilotPrompt'
        QtMocHelpers::MethodData<void(const QString &)>(12, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QString, 13 },
        }}),
        // Method 'launchForgeFinetune'
        QtMocHelpers::MethodData<void(const QString &, int)>(14, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QString, 15 }, { QMetaType::Int, 16 },
        }}),
        // Method 'exportForensicDossier'
        QtMocHelpers::MethodData<QString(const QString &)>(17, 2, QMC::AccessPublic, QMetaType::QString, {{
            { QMetaType::QString, 18 },
        }}),
    };
    QtMocHelpers::UintData qt_properties {
        // property 'managerAddr'
        QtMocHelpers::PropertyData<QString>(19, QMetaType::QString, QMC::DefaultPropertyFlags | QMC::Writable | QMC::StdCppSet, 0),
        // property 'connected'
        QtMocHelpers::PropertyData<bool>(20, QMetaType::Bool, QMC::DefaultPropertyFlags, 1),
        // property 'activeSeats'
        QtMocHelpers::PropertyData<int>(21, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'licensedSeats'
        QtMocHelpers::PropertyData<int>(22, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'totalIncidents'
        QtMocHelpers::PropertyData<int>(23, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'totalRawAlerts'
        QtMocHelpers::PropertyData<int>(24, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'compressionRatio'
        QtMocHelpers::PropertyData<double>(25, QMetaType::Double, QMC::DefaultPropertyFlags, 1),
        // property 'trismUparPct'
        QtMocHelpers::PropertyData<double>(26, QMetaType::Double, QMC::DefaultPropertyFlags, 1),
        // property 'trismBlocked'
        QtMocHelpers::PropertyData<int>(27, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'trismPrompts'
        QtMocHelpers::PropertyData<int>(28, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'slabIntact'
        QtMocHelpers::PropertyData<bool>(29, QMetaType::Bool, QMC::DefaultPropertyFlags, 1),
        // property 'slabRecords'
        QtMocHelpers::PropertyData<int>(30, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'slabHead'
        QtMocHelpers::PropertyData<QString>(31, QMetaType::QString, QMC::DefaultPropertyFlags, 1),
        // property 'latestOpenVinoUs'
        QtMocHelpers::PropertyData<double>(32, QMetaType::Double, QMC::DefaultPropertyFlags, 2),
        // property 'latestCbfMargin'
        QtMocHelpers::PropertyData<double>(33, QMetaType::Double, QMC::DefaultPropertyFlags, 2),
        // property 'totalXdpDrops'
        QtMocHelpers::PropertyData<int>(34, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'totalWxKills'
        QtMocHelpers::PropertyData<int>(35, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'totalCbfBlocks'
        QtMocHelpers::PropertyData<int>(36, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'totalHoneynetLures'
        QtMocHelpers::PropertyData<int>(37, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'maxLatencyAxis'
        QtMocHelpers::PropertyData<double>(38, QMetaType::Double, QMC::DefaultPropertyFlags, 2),
        // property 'sampleTick'
        QtMocHelpers::PropertyData<int>(39, QMetaType::Int, QMC::DefaultPropertyFlags, 2),
        // property 'fleetNodes'
        QtMocHelpers::PropertyData<QVariantList>(40, 0x80000000 | 41, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 1),
        // property 'incidents'
        QtMocHelpers::PropertyData<QVariantList>(42, 0x80000000 | 41, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 1),
        // property 'forgeEpochs'
        QtMocHelpers::PropertyData<QVariantList>(43, 0x80000000 | 41, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 1),
        // property 'otaStatus'
        QtMocHelpers::PropertyData<QVariantMap>(44, 0x80000000 | 45, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 1),
        // property 'slabRecordsList'
        QtMocHelpers::PropertyData<QVariantList>(46, 0x80000000 | 41, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 1),
        // property 'complianceFrameworks'
        QtMocHelpers::PropertyData<QVariantList>(47, 0x80000000 | 41, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 1),
        // property 'complianceOverallPct'
        QtMocHelpers::PropertyData<double>(48, QMetaType::Double, QMC::DefaultPropertyFlags, 1),
        // property 'copilotLog'
        QtMocHelpers::PropertyData<QVariantList>(49, 0x80000000 | 41, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 3),
        // property 'statusBanner'
        QtMocHelpers::PropertyData<QString>(50, QMetaType::QString, QMC::DefaultPropertyFlags, 1),
    };
    QtMocHelpers::UintData qt_enums {
    };
    return QtMocHelpers::metaObjectData<StudioBackend, qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t>(QMC::MetaObjectFlag{}, qt_stringData,
            qt_methods, qt_properties, qt_enums);
}
Q_CONSTINIT const QMetaObject sentinel_studio::StudioBackend::staticMetaObject = { {
    QMetaObject::SuperData::link<QObject::staticMetaObject>(),
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t>.stringdata,
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t>.data,
    qt_static_metacall,
    nullptr,
    qt_staticMetaObjectRelocatingContent<qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t>.metaTypes,
    nullptr
} };

void sentinel_studio::StudioBackend::qt_static_metacall(QObject *_o, QMetaObject::Call _c, int _id, void **_a)
{
    auto *_t = static_cast<StudioBackend *>(_o);
    if (_c == QMetaObject::InvokeMetaMethod) {
        switch (_id) {
        case 0: _t->managerAddrChanged(); break;
        case 1: _t->stateUpdated(); break;
        case 2: _t->telemetrySampled((*reinterpret_cast<std::add_pointer_t<int>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<double>>(_a[2])),(*reinterpret_cast<std::add_pointer_t<double>>(_a[3]))); break;
        case 3: _t->copilotUpdated(); break;
        case 4: _t->onTelemetryTick(); break;
        case 5: _t->onSlowPollTick(); break;
        case 6: _t->pollManagerNow(); break;
        case 7: _t->sendCopilotPrompt((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1]))); break;
        case 8: _t->launchForgeFinetune((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<int>>(_a[2]))); break;
        case 9: { QString _r = _t->exportForensicDossier((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])));
            if (_a[0]) *reinterpret_cast<QString*>(_a[0]) = std::move(_r); }  break;
        default: ;
        }
    }
    if (_c == QMetaObject::IndexOfMethod) {
        if (QtMocHelpers::indexOfMethod<void (StudioBackend::*)()>(_a, &StudioBackend::managerAddrChanged, 0))
            return;
        if (QtMocHelpers::indexOfMethod<void (StudioBackend::*)()>(_a, &StudioBackend::stateUpdated, 1))
            return;
        if (QtMocHelpers::indexOfMethod<void (StudioBackend::*)(int , double , double )>(_a, &StudioBackend::telemetrySampled, 2))
            return;
        if (QtMocHelpers::indexOfMethod<void (StudioBackend::*)()>(_a, &StudioBackend::copilotUpdated, 3))
            return;
    }
    if (_c == QMetaObject::ReadProperty) {
        void *_v = _a[0];
        switch (_id) {
        case 0: *reinterpret_cast<QString*>(_v) = _t->managerAddr(); break;
        case 1: *reinterpret_cast<bool*>(_v) = _t->connected(); break;
        case 2: *reinterpret_cast<int*>(_v) = _t->activeSeats(); break;
        case 3: *reinterpret_cast<int*>(_v) = _t->licensedSeats(); break;
        case 4: *reinterpret_cast<int*>(_v) = _t->totalIncidents(); break;
        case 5: *reinterpret_cast<int*>(_v) = _t->totalRawAlerts(); break;
        case 6: *reinterpret_cast<double*>(_v) = _t->compressionRatio(); break;
        case 7: *reinterpret_cast<double*>(_v) = _t->trismUparPct(); break;
        case 8: *reinterpret_cast<int*>(_v) = _t->trismBlocked(); break;
        case 9: *reinterpret_cast<int*>(_v) = _t->trismPrompts(); break;
        case 10: *reinterpret_cast<bool*>(_v) = _t->slabIntact(); break;
        case 11: *reinterpret_cast<int*>(_v) = _t->slabRecords(); break;
        case 12: *reinterpret_cast<QString*>(_v) = _t->slabHead(); break;
        case 13: *reinterpret_cast<double*>(_v) = _t->latestOpenVinoUs(); break;
        case 14: *reinterpret_cast<double*>(_v) = _t->latestCbfMargin(); break;
        case 15: *reinterpret_cast<int*>(_v) = _t->totalXdpDrops(); break;
        case 16: *reinterpret_cast<int*>(_v) = _t->totalWxKills(); break;
        case 17: *reinterpret_cast<int*>(_v) = _t->totalCbfBlocks(); break;
        case 18: *reinterpret_cast<int*>(_v) = _t->totalHoneynetLures(); break;
        case 19: *reinterpret_cast<double*>(_v) = _t->maxLatencyAxis(); break;
        case 20: *reinterpret_cast<int*>(_v) = _t->sampleTick(); break;
        case 21: *reinterpret_cast<QVariantList*>(_v) = _t->fleetNodes(); break;
        case 22: *reinterpret_cast<QVariantList*>(_v) = _t->incidents(); break;
        case 23: *reinterpret_cast<QVariantList*>(_v) = _t->forgeEpochs(); break;
        case 24: *reinterpret_cast<QVariantMap*>(_v) = _t->otaStatus(); break;
        case 25: *reinterpret_cast<QVariantList*>(_v) = _t->slabRecordsList(); break;
        case 26: *reinterpret_cast<QVariantList*>(_v) = _t->complianceFrameworks(); break;
        case 27: *reinterpret_cast<double*>(_v) = _t->complianceOverallPct(); break;
        case 28: *reinterpret_cast<QVariantList*>(_v) = _t->copilotLog(); break;
        case 29: *reinterpret_cast<QString*>(_v) = _t->statusBanner(); break;
        default: break;
        }
    }
    if (_c == QMetaObject::WriteProperty) {
        void *_v = _a[0];
        switch (_id) {
        case 0: _t->setManagerAddr(*reinterpret_cast<QString*>(_v)); break;
        default: break;
        }
    }
}

const QMetaObject *sentinel_studio::StudioBackend::metaObject() const
{
    return QObject::d_ptr->metaObject ? QObject::d_ptr->dynamicMetaObject() : &staticMetaObject;
}

void *sentinel_studio::StudioBackend::qt_metacast(const char *_clname)
{
    if (!_clname) return nullptr;
    if (!strcmp(_clname, qt_staticMetaObjectStaticContent<qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t>.strings))
        return static_cast<void*>(this);
    return QObject::qt_metacast(_clname);
}

int sentinel_studio::StudioBackend::qt_metacall(QMetaObject::Call _c, int _id, void **_a)
{
    _id = QObject::qt_metacall(_c, _id, _a);
    if (_id < 0)
        return _id;
    if (_c == QMetaObject::InvokeMetaMethod) {
        if (_id < 10)
            qt_static_metacall(this, _c, _id, _a);
        _id -= 10;
    }
    if (_c == QMetaObject::RegisterMethodArgumentMetaType) {
        if (_id < 10)
            *reinterpret_cast<QMetaType *>(_a[0]) = QMetaType();
        _id -= 10;
    }
    if (_c == QMetaObject::ReadProperty || _c == QMetaObject::WriteProperty
            || _c == QMetaObject::ResetProperty || _c == QMetaObject::BindableProperty
            || _c == QMetaObject::RegisterPropertyMetaType) {
        qt_static_metacall(this, _c, _id, _a);
        _id -= 30;
    }
    return _id;
}

// SIGNAL 0
void sentinel_studio::StudioBackend::managerAddrChanged()
{
    QMetaObject::activate(this, &staticMetaObject, 0, nullptr);
}

// SIGNAL 1
void sentinel_studio::StudioBackend::stateUpdated()
{
    QMetaObject::activate(this, &staticMetaObject, 1, nullptr);
}

// SIGNAL 2
void sentinel_studio::StudioBackend::telemetrySampled(int _t1, double _t2, double _t3)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 2, nullptr, _t1, _t2, _t3);
}

// SIGNAL 3
void sentinel_studio::StudioBackend::copilotUpdated()
{
    QMetaObject::activate(this, &staticMetaObject, 3, nullptr);
}
QT_WARNING_POP
